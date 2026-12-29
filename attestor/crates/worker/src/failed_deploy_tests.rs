use crate::jobs::{self, Ctx};
use crate::{provision_deadline, sweep};
use alloy::primitives::{Address, Bytes, B256, U256};
use attestor_shared::auth::status::BootClaim;
use attestor_shared::crypto::RealCrypto;
use attestor_shared::first_data::{FirstData, InMemoryFirstData};
use attestor_shared::mocks::{
    ConfigurableChain, ConfigurableSandbox, ConfigurableStorage, InMemoryDeploymentRepo,
    InMemoryEventBus,
};
use attestor_shared::oss::OssClient;
use attestor_shared::{
    ChainClient, CloneFromParams, Config, ContainerRecord, ContainerReportStatus, ContainerStatus,
    DeploymentRepo, IDataInput, IntelligentData, JobId, JobPayload, MintParams, ProviderInstance,
    ReapCause, ReapedJob, ReceiptSummary, SandboxClient, SandboxCreateResponse, SandboxEnvelope,
    SandboxInfo, SealId, StageStatus, StorageClient, TransactionOutcome,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{DateTime, Duration, Utc};
use futures::future::BoxFuture;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

fn cfg() -> Config {
    Config {
        pq_keys_enabled: false,
        pq_data_keys_enabled: false,
        chain_rpc: "http://localhost:0".into(),
        chain_id: 1,
        agentic_id_addr: Address::ZERO,
        canonical_addr: Address::ZERO,
        tapp_registry_addr: Address::ZERO,
        storage_indexer: "indexer.example".into(),
        sandbox_endpoint: "http://localhost:0".into(),
        mock_sandbox: true,
        attestor_public_url: String::new(),
        db_url: String::new(),
        bind: "0.0.0.0:0".into(),
        job_retention_seconds: 3600,
        mock_tee: true,
        mock_app_private_key: None,
        mock_app_eth_address: None,
        mock_kms: true,
        mock_app_secret: None,
        mock_storage: true,
        tapp_ip: "127.0.0.1".into(),
        tapp_port: 0,
        app_id: None,
        kms_app_id: None,
        sandbox_app_id: None,
        sandbox_provider_addr: None,
        sandbox_serving_addr: None,
        sandbox_broker: None,
        storage_accounts: None,
        reputation_registry_addr: None,
        verified_feedback_addr: None,
        feedback_batcher_addr: None,
        clone_gate_addr: None,
        standard_clone_authorizer_addr: None,
        tee_data_verifier_addr: None,
        console_enabled: true,
        console_origins: vec![],
        secret_env_enabled: false,
        cli_latest: String::new(),
        cli_notes: String::new(),
        releases_file: String::new(),
        sandbox_snapshot: "0g-test-sealed".into(),
        sandbox_public_ports: vec![],
        frameworks: vec![attestor_shared::Framework {
            name: "0g-harness".into(),
            image: None,
        }],
        tapp_socket: None,
        chain_priority_fee_gwei: 2,
        chain_max_fee_gwei: 10,
        indexer_start_block: None,
        oss_key_prefix: "test".into(),
        sandbox_proxy_addr: "h.local:80".into(),
        agent_serve_port: 8080,
        agent_serve_path: "/result".into(),
        agent_dashboard_port: 8080,
        agent_dashboard_path: "/dashboard".into(),
    }
}

type Hook = Arc<dyn Fn(String) -> BoxFuture<'static, ()> + Send + Sync>;

fn hook<F, Fut>(f: F) -> Hook
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    Arc::new(move |id| Box::pin(f(id)) as BoxFuture<'static, ()>)
}

struct HookedSandbox {
    inner: Arc<ConfigurableSandbox>,
    on_delete: Mutex<Option<Hook>>,
    on_get: Mutex<Option<Hook>>,
}

#[async_trait::async_trait]
impl SandboxClient for HookedSandbox {
    async fn create(
        &self,
        seal: SealId,
        envelope: &SandboxEnvelope,
        ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse> {
        self.inner.create(seal, envelope, ticket).await
    }
    async fn start(&self, seal: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.inner.start(seal, envelope).await
    }
    async fn stop(&self, seal: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.inner.stop(seal, envelope).await
    }
    async fn admin_delete(&self, sandbox: &str) -> anyhow::Result<()> {
        let hook = self.on_delete.lock().unwrap().take();
        if let Some(hook) = hook {
            hook(sandbox.to_string()).await;
        }
        self.inner.admin_delete(sandbox).await
    }
    async fn get_sandbox(&self, sandbox: &str) -> anyhow::Result<Option<SandboxInfo>> {
        let hook = self.on_get.lock().unwrap().take();
        if let Some(hook) = hook {
            hook(sandbox.to_string()).await;
        }
        self.inner.get_sandbox(sandbox).await
    }
    async fn grant_lookup(
        &self,
        owner: Address,
        grantee: Address,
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
    async fn start_as_app(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        self.inner.start_as_app(seal, sandbox).await
    }
    async fn stop_as_app(&self, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
        self.inner.stop_as_app(seal, sandbox).await
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Boot {
    Provisioned,
    Running,
}

#[derive(Clone, Copy, PartialEq)]
enum Mint {
    Reverts,
    HasNoReceipt,
    IsStillAwaited,
}

fn after_boot(w: &World, boot: Boot, mint: Mint) {
    let (repo, chain) = (w.repo.clone(), w.chain.clone());
    *w.chain.on_receipt.lock().unwrap() = Some(Arc::new(move |tx_hash| {
        let (repo, chain) = (repo.clone(), chain.clone());
        Box::pin(async move {
            while repo.get(seal()).await.unwrap().and_then(|d| d.sandbox_id).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            let token = container_provisions(&repo, seal())
                .await
                .expect("the container provisions while the mint is awaited");
            if boot == Boot::Running {
                container_reports_running(&repo, seal(), token).await;
            }
            match mint {
                Mint::IsStillAwaited => std::future::pending().await,
                Mint::HasNoReceipt => Some(Err(anyhow::anyhow!("one RPC error while polling the receipt"))),
                Mint::Reverts => {
                    chain.seal_to_agent.lock().unwrap().remove(&seal());
                    Some(Ok(ReceiptSummary {
                        tx_hash,
                        block_number: 0,
                        success: false,
                        agent_id: None,
                    }))
                }
            }
        })
    }));
}

fn record() -> ContainerRecord {
    ContainerRecord {
        pubkey: Bytes::from(vec![2u8; 33]),
        image_hash: B256::repeat_byte(0x11),
        provider: ProviderInstance {
            chain_id: 1,
            registry_address: Address::ZERO,
            app_id: "sandbox".into(),
            registered_at: 1,
            signer: Address::ZERO,
        },
    }
}

async fn container_provisions(repo: &InMemoryDeploymentRepo, seal: SealId) -> Option<[u8; 32]> {
    let d = repo.get(seal).await.unwrap().unwrap();
    if d.storage_stage.is_failed() || d.mint_stage.is_failed() {
        return None;
    }
    if matches!(d.container_stage, StageStatus::Stopped { .. }) {
        return None;
    }
    let auth = repo.boot_authorization(seal).await.unwrap()?;
    if !auth.enabled || auth.sandbox_id.is_none() || auth.sandbox_id != d.sandbox_id {
        return None;
    }
    let claim = BootClaim {
        generation: auth.generation,
        ticket_hash: auth.ticket_hash,
        boot_id: B256::repeat_byte(0x42),
        started_at: auth.started_at + 1,
    };
    let token = [9u8; 32];
    repo.bind_status_boot(seal, &record(), token, None, &claim)
        .await
        .unwrap()
        .then_some(token)
}

async fn container_reports_running(repo: &InMemoryDeploymentRepo, seal: SealId, token: [u8; 32]) {
    let now = Utc::now();
    assert!(repo
        .apply_status_report(
            seal,
            token,
            StageStatus::Confirmed { at: now },
            None,
            &ContainerStatus {
                level: ContainerReportStatus::Running,
                reason: None,
                at: now,
            },
        )
        .await
        .unwrap());
}

struct World {
    ctx: Ctx,
    chain: Arc<ConfigurableChain>,
    sandbox: Arc<ConfigurableSandbox>,
    hooked: Arc<HookedSandbox>,
    storage: Arc<ConfigurableStorage>,
    first_data: Arc<InMemoryFirstData>,
    repo: Arc<InMemoryDeploymentRepo>,
    events: Arc<InMemoryEventBus>,
}

fn seal() -> SealId {
    B256::repeat_byte(0x77)
}

fn world() -> World {
    let chain = Arc::new(ConfigurableChain::new());
    let sandbox = Arc::new(ConfigurableSandbox::new());
    let hooked = Arc::new(HookedSandbox {
        inner: sandbox.clone(),
        on_delete: Mutex::new(None),
        on_get: Mutex::new(None),
    });
    let repo = Arc::new(InMemoryDeploymentRepo::new());
    let events = Arc::new(InMemoryEventBus::new());
    let mut d = attestor_shared::mocks::deployment_fixture(seal());
    d.owner = Address::ZERO;
    repo.seed(d);
    let storage = Arc::new(ConfigurableStorage::new());
    *chain.entries_known_by.lock().unwrap() = Some(storage.clone());
    let first_data = InMemoryFirstData::where_minted({
        let repo = repo.clone();
        Arc::new(move |seal| repo.by_seal.lock().unwrap().get(&seal).is_some_and(|d| d.agent_id.is_some()))
    });
    let ctx = Ctx {
        cfg: cfg(),
        crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
        chain: chain.clone(),
        storage: storage.clone(),
        first_data: first_data.clone(),
        sandbox: hooked.clone(),
        deployments: repo.clone(),
        events: events.clone(),
        oss: OssClient::for_test(),
        credentials: attestor_shared::credentials_repo::in_memory(),
        delegations: attestor_shared::auth::delegation_store::in_memory(),
        runtime_creates: attestor_shared::runtime_creates::in_memory(),
        placements: attestor_shared::broker::in_memory_placements(),
        ways: std::sync::Arc::new(attestor_shared::sandbox_ways::SandboxWays::deposit_only(
            hooked.clone(),
        )),
        notes: attestor_shared::placements::InMemoryCreateNotes::new(),
        placement_queries: attestor_shared::placements::PlacementsMirror::new(),
    };
    World {
        ctx,
        chain,
        sandbox,
        hooked,
        storage,
        first_data,
        repo,
        events,
    }
}

fn envelope(action: &str, resource: &str) -> SandboxEnvelope {
    let canonical = serde_json::json!({
        "action": action,
        "expires_at": 9_999_999_999_i64,
        "nonce": "00000000000000000000000000000000",
        "payload": {"snapshot": "stub"},
        "resource_id": resource,
    });
    SandboxEnvelope {
        wallet_address: Address::ZERO,
        signed_message_b64: B64.encode(serde_json::to_vec(&canonical).unwrap()),
        wallet_signature: Bytes::new(),
    }
}

fn deploy() -> JobPayload {
    JobPayload::Deploy {
        seal_id: seal(),
        owner: Address::ZERO,
        i_data: vec![IDataInput {
            role: "persona".into(),
            plaintext: serde_json::json!({"system_prompt": "You are Sage."}),
            extra: Default::default(),
        }],
        name: "Sage".into(),
        description: "helper".into(),
        image: None,
        sandbox_envelope: Some(envelope("create", "")),
        await_credentials: false,
        await_storage_card: false,
    }
}

async fn row(w: &World) -> attestor_shared::Deployment {
    w.repo.get(seal()).await.unwrap().unwrap()
}

fn is_older(w: &World, minutes: i64) {
    let mut rows = w.repo.by_seal.lock().unwrap();
    let d = rows.get_mut(&seal()).unwrap();
    for stage in [&mut d.storage_stage, &mut d.mint_stage] {
        if let StageStatus::Submitted { at, .. } | StageStatus::Confirmed { at } = stage {
            *at = Utc::now() - Duration::minutes(minutes);
        }
    }
}

async fn minute(w: &World) {
    jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
    jobs::reconcile_with_chain(&w.ctx).await;
}

async fn all_passes(w: &World, now: DateTime<Utc>) {
    jobs::recover_created_runtimes(&w.ctx).await.unwrap();
    minute(w).await;
    provision_deadline::reconcile_provision_timeouts(
        w.repo.as_ref(),
        w.ctx.runtime_creates.as_ref(),
        w.ctx.sandbox.as_ref(),
        w.events.as_ref(),
        now,
    )
    .await;
    let mut reports = sweep::ReportPath::unpinned();
    sweep::reconcile_stale_runners(
        w.repo.as_ref(),
        w.ctx.placements.as_ref(),
        w.ctx.sandbox.as_ref(),
        w.events.as_ref(),
        &mut reports,
        &mut sweep::AccountReportPaths::new(None),
        |_| async { false },
        now,
    )
    .await;
}

fn abandoned(kind: &str) -> ReapedJob {
    ReapedJob {
        id: JobId::new_v4(),
        taken_at: None,
        kind: Some(kind.into()),
        seal_id: Some(seal()),
        cause: ReapCause::Abandoned,
        followed: false,
    }
}

fn provider_calls(w: &World) -> (u64, u64) {
    (
        w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
        w.sandbox.app_stop_calls.load(Ordering::SeqCst),
    )
}

fn cleanup_fails(w: &World, fails: bool) {
    w.sandbox.admin_delete_fails.store(fails, Ordering::SeqCst);
    w.sandbox.app_stop_fails.store(fails, Ordering::SeqCst);
}

async fn holds_nothing(w: &World) {
    let d = row(w).await;
    assert_eq!(d.sandbox_id, None);
    assert!(matches!(d.container_stage, StageStatus::NotStarted));
    assert_eq!(d.provision_deadline, None);
    assert_eq!(d.phase, attestor_shared::DeploymentPhase::Failed);
    assert!(w
        .repo
        .boot_authorization(seal())
        .await
        .unwrap()
        .is_none_or(|a| !a.enabled && a.sandbox_id.is_none()));
}

async fn queued(w: &World) -> Vec<String> {
    let pending = w.repo.pending_operator_teardowns().await.unwrap();
    pending.into_iter().map(|(_, sandbox)| sandbox).collect()
}

async fn deleted_within_a_day(w: &World) {
    let now = Utc::now();
    for hours in [1, 24] {
        all_passes(w, now + Duration::hours(hours)).await;
    }
    assert!(provider_calls(w).0 > 0);
    assert_eq!(queued(w).await, Vec::<String>::new());
}

#[tokio::test]
async fn a_worker_killed_at_the_cleanup_leaves_the_sandbox_to_the_reaper() {
    let w = world();
    after_boot(&w, Boot::Provisioned, Mint::Reverts);
    *w.hooked.on_delete.lock().unwrap() = Some(hook(|_| std::future::pending::<()>()));
    let job = tokio::time::timeout(
        std::time::Duration::from_millis(700),
        jobs::run(&w.ctx, deploy()),
    )
    .await;
    assert!(job.is_err());
    holds_nothing(&w).await;
    assert_eq!(queued(&w).await, vec!["mock-id"]);
    assert!(jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned("deploy")).await);
    deleted_within_a_day(&w).await;
    holds_nothing(&w).await;
}

#[tokio::test]
async fn a_worker_killed_while_the_mint_is_awaited_leaves_the_rest_to_the_passes() {
    for (is_on_chain, boot) in [(true, Boot::Provisioned), (true, Boot::Running), (false, Boot::Provisioned)] {
        let w = world();
        after_boot(&w, boot, Mint::IsStillAwaited);
        let job = tokio::time::timeout(
            std::time::Duration::from_millis(700),
            jobs::run(&w.ctx, deploy()),
        )
        .await;
        assert!(job.is_err());
        assert!(jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned("deploy")).await);
        assert_eq!(row(&w).await.sandbox_id.as_deref(), Some("mock-id"));
        assert_eq!(provider_calls(&w), (0, 0));
        if !is_on_chain {
            w.chain.seal_to_agent.lock().unwrap().remove(&seal());
            let sent = w.chain.receipts.lock().unwrap().drain().map(|(tx, _)| tx).collect::<Vec<_>>();
            w.chain.dropped.lock().unwrap().extend(sent);
        }
        is_older(&w, 11);
        minute(&w).await;
        let d = row(&w).await;
        if is_on_chain {
            assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
            assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
            is_older(&w, 3);
            minute(&w).await;
            assert!(!row(&w).await.agent_uri.is_empty(), "the mint has named its card");
        } else {
            minute(&w).await;
            holds_nothing(&w).await;
            deleted_within_a_day(&w).await;
        }
    }
}

#[tokio::test]
async fn a_reverted_mint_deletes_the_sandbox_and_locks_its_container_out() {
    let w = world();
    after_boot(&w, Boot::Provisioned, Mint::Reverts);
    jobs::run(&w.ctx, deploy()).await.expect_err("the mint is reverted");
    holds_nothing(&w).await;
    assert_eq!(provider_calls(&w), (1, 0));
    assert_eq!(queued(&w).await, Vec::<String>::new());
    let report = w
        .repo
        .apply_status_report(
            seal(),
            [9u8; 32],
            StageStatus::Confirmed { at: Utc::now() },
            None,
            &ContainerStatus {
                level: ContainerReportStatus::Running,
                reason: None,
                at: Utc::now(),
            },
        )
        .await
        .unwrap();
    assert!(!report);
    holds_nothing(&w).await;
    assert!(w.first_data.claim(60, 10).await.unwrap().is_empty(), "nobody pays for the data of an agent that never came to be");
}

#[tokio::test]
async fn a_sandbox_that_cannot_be_deleted_is_tried_again_until_it_can() {
    let w = world();
    after_boot(&w, Boot::Provisioned, Mint::Reverts);
    cleanup_fails(&w, true);
    jobs::run(&w.ctx, deploy()).await.expect_err("the mint is reverted");
    holds_nothing(&w).await;
    all_passes(&w, Utc::now() + Duration::hours(1)).await;
    assert_eq!(queued(&w).await, vec!["mock-id"]);
    cleanup_fails(&w, false);
    deleted_within_a_day(&w).await;
}

#[tokio::test]
async fn a_retry_brings_a_new_sandbox_however_the_old_one_went() {
    for cleanup_works_at_once in [true, false] {
        let w = world();
        after_boot(&w, Boot::Provisioned, Mint::Reverts);
        cleanup_fails(&w, !cleanup_works_at_once);
        jobs::run(&w.ctx, deploy()).await.expect_err("the mint is reverted");
        *w.chain.on_receipt.lock().unwrap() = None;
        owner_retries(&w).await;
        let d = row(&w).await;
        assert_eq!(d.sandbox_id.as_deref(), Some("sb-after-retry"));
        assert!(!d.storage_stage.is_failed() && !d.mint_stage.is_failed());
        cleanup_fails(&w, false);
        jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
        assert_eq!(row(&w).await.sandbox_id.as_deref(), Some("sb-after-retry"));
        assert_eq!(queued(&w).await, Vec::<String>::new());
        assert!(container_provisions(&w.repo, seal()).await.is_some());
    }
}

#[tokio::test]
async fn the_sandbox_is_bought_once_the_mint_is_sent_and_does_not_wait_for_the_chain() {
    let w = world();
    let (repo, sandbox) = (w.repo.clone(), w.sandbox.clone());
    *w.chain.before_register.lock().unwrap() = Some(Arc::new({
        let sandbox = sandbox.clone();
        move |_| {
            let sandbox = sandbox.clone();
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                assert_eq!(sandbox.create_calls.load(Ordering::SeqCst), 0, "nothing is sent yet");
                None
            })
        }
    }));
    *w.chain.on_receipt.lock().unwrap() = Some(Arc::new(move |_| {
        let (repo, sandbox) = (repo.clone(), sandbox.clone());
        Box::pin(async move {
            while repo.get(seal()).await.unwrap().and_then(|d| d.sandbox_id).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            assert_eq!(sandbox.create_calls.load(Ordering::SeqCst), 1);
            None
        })
    }));
    tokio::time::timeout(std::time::Duration::from_secs(5), jobs::run(&w.ctx, deploy()))
        .await
        .expect("the sandbox comes while the chain is still working")
        .unwrap();
}

#[tokio::test]
async fn a_deploy_is_done_without_the_storage_and_sends_one_transaction() {
    let w = world();
    w.storage.lookup_fails.store(true, Ordering::SeqCst);
    w.storage.put_fails.store(true, Ordering::SeqCst);
    w.storage.entry_fails.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let d = row(&w).await;
    assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    assert_eq!(d.agent_uri, w.ctx.oss.public_url(&format!("test/{}/card.json", hex::encode(seal()))));
    assert_eq!(d.agent_card["registrations"][0]["agentId"], "1");
    assert_eq!(w.chain.set_uri_calls.load(Ordering::SeqCst), 0, "the mint has named the card");
    let kept = w.first_data.kept_for(&[seal()]).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert!(w.first_data.content(kept[0]).await.unwrap().is_some_and(|c| !c.is_empty()));
    assert_eq!(w.first_data.claim(60, 10).await.unwrap().len(), 1, "it waits for the storage");
}

#[tokio::test]
async fn a_node_that_does_not_know_the_agent_yet_costs_no_second_transaction() {
    let w = world();
    w.chain.uris_unread.store(3, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.unwrap();
    assert_eq!(w.chain.set_uri_calls.load(Ordering::SeqCst), 0);
    assert!(!row(&w).await.agent_uri.is_empty());
}

#[tokio::test]
async fn a_deploy_whose_owner_sends_something_after_it_says_until_when_it_is_awaited() {
    for (key, card) in [(true, false), (false, true), (true, true), (false, false)] {
        let w = world();
        let JobPayload::Deploy { seal_id, owner, i_data, name, description, image, sandbox_envelope, .. } = deploy() else {
            unreachable!()
        };
        let payload = JobPayload::Deploy {
            seal_id,
            owner,
            i_data,
            name,
            description,
            image,
            sandbox_envelope,
            await_credentials: key,
            await_storage_card: card,
        };
        let began = tokio::time::Instant::now();
        jobs::run(&w.ctx, payload).await.unwrap();
        assert!(began.elapsed() < std::time::Duration::from_secs(5), "the job itself waits for nobody");
        assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), 1);
        let awaited = w.repo.awaited_from_owner(seal()).await.unwrap();
        let within = |until: Option<chrono::DateTime<Utc>>, seconds: i64| {
            until.map(|at| (at - Utc::now()).num_seconds() > seconds - 10 && at <= Utc::now() + Duration::seconds(seconds))
        };
        assert_eq!(within(awaited.credentials_until, 60), key.then_some(true));
        assert_eq!(within(awaited.storage_card_until, 20), card.then_some(true));
    }
}

async fn owner_retries(w: &World) {
    let artifacts = row(w).await.i_data;
    *w.sandbox.create_id.lock().unwrap() = "sb-after-retry".into();
    jobs::run(
        &w.ctx,
        JobPayload::ResumeDeploy {
            seal_id: seal(),
            artifacts,
            sandbox_envelope: Some(envelope("create", "")),
        },
    )
    .await
    .expect("the retry succeeds");
}

#[tokio::test]
async fn a_mint_that_fails_before_the_create_costs_no_sandbox() {
    let w = world();
    w.chain.register_fails.store(true, Ordering::SeqCst);
    jobs::run(&w.ctx, deploy()).await.expect_err("the mint fails");
    holds_nothing(&w).await;
    assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), 0);
    w.chain.register_fails.store(false, Ordering::SeqCst);
    owner_retries(&w).await;
    assert_eq!(row(&w).await.sandbox_id.as_deref(), Some("sb-after-retry"));
}

#[tokio::test]
async fn a_reset_after_a_failed_deploy_finishes_the_deploy_and_brings_the_agent_up() {
    for fails in ["on chain", "before it is sent"] {
        let w = world();
        if fails == "on chain" {
            after_boot(&w, Boot::Provisioned, Mint::Reverts);
        } else {
            w.chain.register_fails.store(true, Ordering::SeqCst);
        }
        jobs::run(&w.ctx, deploy()).await.expect_err("it fails");
        holds_nothing(&w).await;
        *w.chain.on_receipt.lock().unwrap() = None;
        w.chain.register_fails.store(false, Ordering::SeqCst);
        *w.sandbox.create_id.lock().unwrap() = "sb-reset".into();
        jobs::run(&w.ctx, reset()).await.expect("the reset finishes it");
        let d = row(&w).await;
        assert_eq!(d.sandbox_id.as_deref(), Some("sb-reset"), "{fails}");
        assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
        assert!(!d.agent_uri.is_empty() && d.i_data.is_empty());
        assert!(container_provisions(&w.repo, seal()).await.is_some());
    }
}

fn reset() -> JobPayload {
    JobPayload::SandboxRecreate {
        seal_id: seal(),
        sandbox_envelope: envelope("create", ""),
    }
}

// The worker dies while the provider makes the new sandbox: the row waits without a reason, as after any
// create, and still has the sandbox in which the agent ran.
#[tokio::test]
async fn a_reset_that_is_cut_off_does_not_cost_the_agent_its_old_sandbox() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    container_reports_running(&w.repo, seal(), token).await;
    w.repo
        .heartbeats
        .lock()
        .unwrap()
        .insert(seal(), Utc::now() - Duration::hours(1));

    w.sandbox.create_delay_ms.store(60_000, Ordering::SeqCst);
    {
        let job = jobs::run(&w.ctx, reset());
        tokio::pin!(job);
        while w.sandbox.create_calls.load(Ordering::SeqCst) < 2 {
            tokio::select! {
                ended = &mut job => panic!("the reset ended before its create: {ended:?}"),
                _ = tokio::time::sleep(std::time::Duration::from_millis(5)) => {}
            }
        }
    }
    let d = row(&w).await;
    assert!(matches!(d.container_stage, StageStatus::Submitted { .. }), "{:?}", d.container_stage);
    assert_eq!((d.provision_timeout_reason, d.sandbox_id.as_deref()), (None, Some("mock-id")));

    *w.sandbox.sandbox_state.lock().unwrap() = Some("error".into());
    all_passes(&w, Utc::now() + Duration::minutes(6)).await;
    let d = row(&w).await;
    assert!(
        matches!(&d.container_stage, StageStatus::Failed { reason, .. } if reason == "sandbox error"),
        "{:?}",
        d.container_stage
    );
    assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
    assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
}

// What the agent wrote is only on that disk: the agent sleeps, its owner starts it, and it goes on where it was.
#[tokio::test]
async fn an_agent_whose_sandbox_crashed_comes_back_on_it_with_a_start() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    container_reports_running(&w.repo, seal(), token).await;
    w.repo
        .heartbeats
        .lock()
        .unwrap()
        .insert(seal(), Utc::now() - Duration::hours(1));

    *w.sandbox.sandbox_state.lock().unwrap() = Some("error".into());
    all_passes(&w, Utc::now()).await;
    let d = row(&w).await;
    assert!(matches!(d.container_stage, StageStatus::Stopped { .. }), "{:?}", d.container_stage);
    assert_eq!(d.phase, attestor_shared::DeploymentPhase::Stopped);

    let start = JobPayload::SandboxStart {
        seal_id: seal(),
        sandbox_envelope: envelope("start", "mock-id"),
        delegation: None,
    };
    jobs::run(&w.ctx, start).await.expect("the provider takes the start");
    *w.sandbox.sandbox_state.lock().unwrap() = Some("started".into());
    let token = container_provisions(&w.repo, seal()).await.expect("its boot is the agent's present one");
    container_reports_running(&w.repo, seal(), token).await;

    let d = row(&w).await;
    assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }), "{:?}", d.container_stage);
    assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
    assert_eq!(w.sandbox.create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(w.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_new_sandbox_that_breaks_before_the_agent_comes_up_is_deleted_and_a_later_one_is_kept() {
    for came_up in [false, true] {
        let w = world();
        jobs::run(&w.ctx, deploy()).await.unwrap();
        if came_up {
            container_provisions(&w.repo, seal()).await.unwrap();
        }
        *w.sandbox.sandbox_state.lock().unwrap() = Some("error".into());
        all_passes(&w, Utc::now() + Duration::minutes(36)).await;
        let d = row(&w).await;
        assert!(matches!(d.container_stage, StageStatus::Failed { .. }), "{:?}", d.container_stage);
        assert_eq!(
            w.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            u64::from(!came_up),
            "the agent came up in it: {came_up}"
        );
    }
}

#[tokio::test]
async fn the_reaper_never_deletes_a_bound_sandbox() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    w.repo
        .enqueue_operator_teardown(seal(), "mock-id")
        .await
        .unwrap();
    assert_eq!(jobs::reap_operator_teardowns(&w.ctx).await.unwrap(), 0);
    assert_eq!(provider_calls(&w), (0, 0));
}

#[tokio::test]
async fn a_transferred_agents_old_sandbox_whose_delete_fails_stays_queued() {
    let w = world();
    {
        let mut rows = w.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&seal()).unwrap();
        d.storage_stage = StageStatus::Confirmed { at: Utc::now() };
        d.mint_stage = StageStatus::Confirmed { at: Utc::now() };
        d.container_stage = StageStatus::Confirmed { at: Utc::now() };
        d.phase = attestor_shared::DeploymentPhase::Running;
        d.agent_id = Some(U256::from(5u64));
        d.sandbox_id = Some("sb-seller".into());
    }
    cleanup_fails(&w, true);
    jobs::run(
        &w.ctx,
        JobPayload::SandboxTeardown {
            seal_id: seal(),
            expected_sandbox_id: Some("sb-seller".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(row(&w).await.sandbox_id, None);
    assert_eq!(queued(&w).await, vec!["sb-seller"]);
    cleanup_fails(&w, false);
    deleted_within_a_day(&w).await;
}

#[tokio::test]
async fn a_receipt_nobody_could_read_leaves_the_sandbox_of_a_minted_agent_alone() {
    for runs_already in [false, true] {
        let w = world();
        let boot = if runs_already { Boot::Running } else { Boot::Provisioned };
        after_boot(&w, boot, Mint::HasNoReceipt);
        jobs::run(&w.ctx, deploy())
            .await
            .expect_err("the receipt is not there");
        jobs::reap_operator_teardowns(&w.ctx).await.unwrap();
        assert_eq!(provider_calls(&w), (0, 0));
        let d = row(&w).await;
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
        assert!(matches!(d.mint_stage, StageStatus::Submitted { .. }));
        *w.chain.on_receipt.lock().unwrap() = None;
        jobs::run(
            &w.ctx,
            JobPayload::ResumeDeploy {
                seal_id: seal(),
                artifacts: d.i_data,
                sandbox_envelope: None,
            },
        )
        .await
        .expect("the retry finds the mint");
        let d = row(&w).await;
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
        assert!(!d.agent_uri.is_empty());
    }
}

#[tokio::test]
async fn a_provisioned_container_that_never_reports_is_stopped_after_half_an_hour() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    container_provisions(&w.repo, seal()).await.unwrap();
    let now = Utc::now();
    all_passes(&w, now + Duration::minutes(29)).await;
    assert_eq!(provider_calls(&w), (0, 0));
    all_passes(&w, now + Duration::minutes(31)).await;
    assert_eq!(provider_calls(&w), (0, 1));
    assert!(matches!(
        row(&w).await.container_stage,
        StageStatus::Failed { .. }
    ));
}

#[tokio::test]
async fn a_first_report_ends_that_wait() {
    let w = world();
    jobs::run(&w.ctx, deploy()).await.unwrap();
    let token = container_provisions(&w.repo, seal()).await.unwrap();
    assert!(row(&w).await.provision_deadline.is_some());
    container_reports_running(&w.repo, seal(), token).await;
    let d = row(&w).await;
    assert_eq!(d.provision_deadline, None);
    assert_eq!(d.provision_timeout_reason, None);
}

#[path = "identity_tests.rs"]
mod identity;
#[path = "history_tests.rs"]
mod history;
