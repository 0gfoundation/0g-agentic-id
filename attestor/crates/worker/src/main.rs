//! Attestor worker. Consumes jobs from Postgres, drives deploy / sandbox
//! lifecycle actions.

#[cfg(test)]
mod failed_deploy_tests;
#[cfg(test)]
mod stop_tests;
mod clean_up;
mod commits;
mod jobs;
mod lineage;
mod lost_creates;
mod provision_deadline;
mod storage_pass;
mod sweep;
mod uploads;

use attestor_shared::{
    chain::connect_http as chain_connect_http,
    crypto::RealCrypto,
    events_bus::PostgresEventBus,
    jobs::PostgresJobQueue,
    kms::{KmsClient, MockKmsClient, TappKmsClient},
    mocks::{MockSandbox, MockStorage},
    oss::OssClient,
    repo::{self, PostgresDeploymentRepo},
    sandbox::{AdminSigner, HttpSandbox},
    storage_zg::ZgStorage,
    tee::{MockTeeKeyProvider, TappTeeKeyProvider, TeeKeyProvider},
    ChainClient, Config, JobQueue, SandboxClient, StorageClient,
};
use jobs::Ctx;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// A running job refreshes its liveness stamp this often.
const JOB_HEARTBEAT: Duration = Duration::from_secs(30);

/// A running job whose stamp is older than this lost its worker (ten missed
/// heartbeats) and is reaped. Liveness, not age, decides: a job's duration
/// is unbounded (a deploy uploads its iData entries one after another, each
/// within the storage client's 750 s budget), and a job that is still
/// executing keeps heartbeating.
const JOB_ABANDONED_AFTER_SECS: i64 = 5 * 60;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    attestor_shared::pinned_tls::install();

    let mut cfg = Config::from_env()?;
    let worker_id = format!("worker-{}", uuid::Uuid::new_v4());
    tracing::info!(%worker_id, rpc = %cfg.chain_rpc, "attestor-worker starting");

    let pool = repo::connect(&cfg.db_url).await?;

    // Attestor EOA key (mock env or local tapp GetAppSigner).
    let tee = build_tee_provider(&cfg).await?;
    let identities =
        attestor_shared::identity::initialize_for_startup(&mut cfg, tee.as_ref()).await?;
    let app_priv = identities.app_private_key;
    let attestor_identity = identities.attestor;
    let discovery = identities.sandbox;
    if let Some(attestor) = &attestor_identity {
        tokio::spawn(attestor.clone().keep_ready());
    }
    if let Some(discovery) = &discovery {
        tokio::spawn(discovery.clone().keep_ready());
    }

    // KMS for per-seal agentSeal derivation (same source as api).
    let kms = build_kms_client(&cfg).await?;
    attestor_shared::kms::verify_material_honored(kms.as_ref()).await?;
    attestor_shared::kms::verify_pq_switches(
        kms.as_ref(),
        cfg.pq_keys_enabled,
        cfg.pq_data_keys_enabled,
    )
    .await?;

    let crypto = Arc::new(RealCrypto::new(
        kms.clone(),
        cfg.chain_id,
        cfg.agentic_id_addr,
    ));
    let chain: Arc<dyn ChainClient> = chain_connect_http(
        &cfg.chain_rpc,
        cfg.agentic_id_addr,
        app_priv,
        cfg.chain_priority_fee_gwei,
        cfg.chain_max_fee_gwei,
        cfg.clone_gate_addr,
        pool.clone(),
    )?;
    // The validator every new container is handed must verify against this
    // AgenticID — refuse to start rather than bake a wrong one fleet-wide.
    attestor_shared::chain::check_verified_feedback_anchor(
        chain.as_ref(),
        cfg.verified_feedback_addr,
        cfg.agentic_id_addr,
    )
    .await?;
    let storage: Arc<dyn StorageClient> = if cfg.mock_storage {
        tracing::info!("storage: using MockStorage (MOCK_STORAGE=true)");
        Arc::new(MockStorage)
    } else {
        tracing::info!(indexer = %cfg.storage_indexer, "storage: using ZgStorage");
        Arc::new(
            ZgStorage::connect(
                &cfg.chain_rpc,
                cfg.chain_id,
                alloy::signers::local::PrivateKeySigner::from_slice(&app_priv)?.address(),
                cfg.storage_indexer.clone(),
                attestor_shared::config::storage_flow_addr(cfg.chain_id)?,
            )
            .await?,
        )
    };
    let sandbox: Arc<dyn SandboxClient> = if cfg.mock_sandbox {
        tracing::info!("sandbox: using MockSandbox (MOCK_SANDBOX=true)");
        Arc::new(MockSandbox)
    } else {
        tracing::info!(endpoint = %cfg.sandbox_endpoint, "sandbox: using HttpSandbox");
        // Stable app signer is authorized by the sandbox's attestor appId
        // role for orphan cleanup and sandbox state inspection.
        let admin_signer = AdminSigner::from_priv(app_priv).ok();
        if cfg.verified_feedback_addr.is_none() {
            tracing::warn!(
                "ATTESTOR_VERIFIED_FEEDBACK_ADDR unset: new containers get a blank \
                 VERIFIED_FEEDBACK_ADDR and emit no X-Agent-Proof (no ServeProofs)"
            );
        }
        let client = HttpSandbox::new(
            cfg.sandbox_endpoint.clone(),
            cfg.attestor_public_url.clone(),
            attestor_shared::sandbox_ways::container_env(&cfg),
            // Public-port allowlist (ATTESTOR_SANDBOX_PUBLIC_PORTS): when set,
            // create bodies carry `publicPorts` so only the agent-serving
            // port is publicly reachable. Empty = all-ports-public (default).
            cfg.sandbox_public_ports.clone(),
            admin_signer,
            cfg.sandbox_provider_addr.map(|a| format!("{:#x}", a)),
        );
        let client = match &discovery {
            Some(d) => client.with_discovery(d.clone()),
            None => client,
        };
        Arc::new(match &attestor_identity {
            Some(identity) => client.with_attestor_identity(identity.clone()),
            None => client,
        })
    };

    let deployments = PostgresDeploymentRepo::new(pool.clone());
    let queue = PostgresJobQueue::new(pool.clone());
    let events = PostgresEventBus::connect(pool.clone()).await?;

    // OSS client is required for the deploy path (setAgentURI second
    // phase). Startup fails fast rather than silently running with a
    // placeholder that breaks the contract handshake.
    let oss = OssClient::from_env().ok_or_else(|| {
        anyhow::anyhow!(
            "OSS client not configured — set OSS_ACCESS_KEY_ID / OSS_ACCESS_KEY_SECRET / OSS_BUCKET"
        )
    })?;

    let saved = attestor_shared::commits::PostgresCommitStore::with_saves_a_day(
        pool.clone(),
        attestor_shared::commits::saves_a_day(std::env::var("ATTESTOR_SAVES_A_DAY").ok().as_deref())?,
    );
    let stores = attestor_shared::placements::Stores::over(pool.clone());
    let placements = stores.placements.clone();
    let placement_queries: std::sync::Arc<dyn attestor_shared::placements::PlacementsQuery> =
        stores.placements.clone();
    let notes: Arc<dyn attestor_shared::placements::CreateNotes> = stores.notes.clone();
    let broker = match attestor_shared::broker_http::connect(
        &cfg,
        app_priv,
        attestor_identity.clone(),
    ) {
        Ok(broker) => broker,
        Err(error) => {
            tracing::warn!(%error, "the sandbox broker client could not be built; the deposit way works");
            None
        }
    };
    let ways = attestor_shared::sandbox_ways::build_router(
        &cfg,
        sandbox.clone(),
        crypto.clone(),
        attestor_identity.clone(),
        broker,
        placements.clone(),
        stores.spent.clone(),
        notes.clone(),
    );
    let sandbox: Arc<dyn SandboxClient> = ways.clone();
    let ctx = Ctx {
        cfg: cfg.clone(),
        crypto,
        chain,
        storage,
        first_data: attestor_shared::first_data::PostgresFirstData::new(pool.clone()),
        sandbox: sandbox.clone(),
        deployments,
        events,
        oss,
        credentials: attestor_shared::credentials_repo::PostgresCredentialRepo::new(pool.clone()),
        delegations: attestor_shared::auth::delegation_store::PostgresDelegationRepo::new(
            pool.clone(),
        ),
        runtime_creates: attestor_shared::runtime_creates::PostgresRuntimeCreateRepo::new(
            pool.clone(),
        ),
        placements,
        ways: ways.clone(),
        notes,
        placement_queries,
    };
    tokio::spawn(uploads::run(ctx.clone()));
    tokio::spawn(commits::run(
        ctx.chain.clone(),
        saved.clone(),
        ctx.deployments.clone(),
        ctx.events.clone(),
        worker_id.clone(),
    ));
    match lost_creates::elsewhere(&ctx).await {
        Ok(lost_creates::Elsewhere {
            agents: 0,
            creates: 0,
        }) => {}
        Ok(elsewhere) => tracing::error!(
            agents = elsewhere.agents,
            unsettled_creates = elsewhere.creates,
            configured = ?cfg.sandbox_broker.as_ref().map(|broker| &broker.app_id),
            "sandboxes were bought at a broker that is not configured any more: those agents cannot be \
             reached, and nobody deletes the sandboxes of creates that got no answer"
        ),
        Err(error) => tracing::warn!(%error, "could not read what was bought at another broker"),
    }

    // Lineage backfill for owner-mode clones without a recorded source
    // (docs/clone-merge.md): at start and then every hour, so a gate
    // upgraded after this start, a failed record and a clone minted through
    // registerWithSeal are all picked up. Nothing is done before the gate is
    // 1.2.0; once every clone has its source a run only reads.
    //
    // One worker process runs it at a time (a Postgres advisory lock): the
    // replicas share the clones and the attestor's wallet, and a second run
    // would only send recordCloneSource transactions that revert.
    {
        let chain = ctx.chain.clone();
        let deployments = ctx.deployments.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
            // Clones found to have their source on chain: not read again.
            let mut known = std::collections::HashSet::new();
            loop {
                every.tick().await;
                let lock = match repo::try_session_lock(&pool, repo::LINEAGE_BACKFILL_LOCK_ID).await
                {
                    Ok(Some(lock)) => lock,
                    Ok(None) => {
                        tracing::debug!("clone lineage backfill: another worker is running it");
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "clone lineage backfill: lock not taken; skipped this time");
                        continue;
                    }
                };
                let run = lineage::backfill_clone_lineage(
                    chain.as_ref(),
                    deployments.as_ref(),
                    &mut known,
                )
                .await;
                lock.release().await;
                match run {
                    Ok(None) => tracing::debug!(
                        "clone lineage backfill: CloneGate before 1.2.0 or not configured, nothing to do"
                    ),
                    Ok(Some(r)) if r.recorded == 0 && r.failed == 0 => tracing::debug!(
                        already = r.already,
                        skipped = r.skipped,
                        "clone lineage backfill: nothing to record"
                    ),
                    Ok(Some(r)) => tracing::info!(
                        recorded = r.recorded,
                        already = r.already,
                        skipped = r.skipped,
                        failed = r.failed,
                        "clone lineage backfill finished"
                    ),
                    Err(e) => tracing::error!(error = %e, "clone lineage backfill failed"),
                }
            }
        });
    }

    let files = Arc::new(attestor_shared::commits::FilesOnChain {
        commits: saved.clone(),
        chain: ctx.chain.clone(),
        deployments: ctx.deployments.clone(),
    });
    let storage = attestor_shared::storage_accounts::from_config(
        &cfg,
        kms.clone(),
        &pool,
        files.clone(),
        Arc::new(attestor_shared::agent_storage::OwnersOnChain {
            chain: ctx.chain.clone(),
            deployments: ctx.deployments.clone(),
        }),
    )
    .await?;
    storage_pass::spawn(storage.clone(), pool.clone());
    clean_up::spawn(files, storage, pool.clone());

    // background sweep task — four responsibilities, same 60s tick:
    //  (a) job-queue retention (delete done/failed older than threshold)
    //  (c) provision deadline (flip stuck container_stage=Submitted to
    //      Failed once `now > provision_deadline`, publish events)
    //  (d) heartbeat staleness (reconcile running rows whose sealed runtime
    //      has stopped reporting against their sandbox; see sweep.rs)
    // (b) the job reaper runs as a task of its own, every 15 s: a request
    //     that was dropped is told without waiting a minute for it.
    {
        let queue = queue.clone();
        let retention = cfg.job_retention_seconds;
        let deployments = ctx.deployments.clone();
        let events = ctx.events.clone();
        let reaper_ctx = ctx.clone();
        // sealed reports through the provider-signed attestor TLS statement;
        // the sweep checks that the provider serves one, as the api relay
        // does, before it reads a stale heartbeat as a dead agent.
        let mut reports = match (&discovery, &attestor_identity) {
            (Some(sandbox), Some(attestor)) => sweep::ReportPath::pinned(
                Arc::new(attestor_shared::identity::DiscoveredTlsSource {
                    sandbox: sandbox.clone(),
                    attestor: attestor.clone(),
                }),
                cfg.chain_id,
                cfg.tapp_registry_addr,
            ),
            _ => sweep::ReportPath::unpinned(),
        };
        let mut account_paths =
            sweep::AccountReportPaths::new(ctx.ways.account().map(|way| way.providers.clone()));
        let placements = ctx.placements.clone();
        tokio::spawn(lost_creates::run(ctx.clone()));
        {
            let queue = queue.clone();
            let deployments = deployments.clone();
            let events = events.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    jobs::reap_and_settle(
                        queue.as_ref(),
                        deployments.as_ref(),
                        events.as_ref(),
                        JOB_ABANDONED_AFTER_SECS,
                    )
                    .await;
                }
            });
        }
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;

                match tokio::time::timeout(
                    Duration::from_secs(10),
                    jobs::recover_created_runtimes(&reaper_ctx),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "accepted create recovery sweep failed")
                    }
                    Err(_) => {
                        tracing::warn!("accepted create recovery sweep deferred remaining records")
                    }
                }
                if let Err(e) = jobs::reap_operator_teardowns(&reaper_ctx).await {
                    tracing::warn!(error = %e, "operator sandbox cleanup sweep failed");
                }

                // (a) Job retention.
                match queue.sweep_expired(retention).await {
                    Ok(n) if n > 0 => tracing::info!(deleted = n, "swept expired jobs"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "job sweep failed"),
                }

                // (c) Provision deadline.
                let now = chrono::Utc::now();
                provision_deadline::wait_for_open_saves(deployments.as_ref(), saved.as_ref(), now)
                    .await;
                provision_deadline::reconcile_provision_timeouts(
                    deployments.as_ref(),
                    reaper_ctx.runtime_creates.as_ref(),
                    &*reaper_ctx.ways.for_passes(),
                    events.as_ref(),
                    now,
                )
                .await;

                let healthz_ok = |(
                    sb,
                    urls,
                ): (
                    String,
                    Option<std::collections::BTreeMap<u16, String>>,
                )| {
                    let ctx = reaper_ctx.clone();
                    async move {
                        let url = attestor_shared::agent_card::build_healthz_url(
                            &ctx.cfg.sandbox_proxy_addr,
                            urls.as_ref(),
                            &sb,
                            ctx.cfg.agent_serve_port,
                        );
                        attestor_shared::agent_card::agent_is_healthy(&url).await
                    }
                };
                sweep::reconcile_stale_runners(
                    deployments.as_ref(),
                    placements.as_ref(),
                    &*reaper_ctx.ways.for_passes(),
                    events.as_ref(),
                    &mut reports,
                    &mut account_paths,
                    healthz_ok,
                    now,
                )
                .await;
            }
        });
    }

    {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let healthz_ok = |(
                sb,
                urls,
            ): (
                String,
                Option<std::collections::BTreeMap<u16, String>>,
            )| {
                let ctx = ctx.clone();
                async move {
                    let url = attestor_shared::agent_card::build_healthz_url(
                        &ctx.cfg.sandbox_proxy_addr,
                        urls.as_ref(),
                        &sb,
                        ctx.cfg.agent_serve_port,
                    );
                    attestor_shared::agent_card::agent_is_healthy(&url).await
                }
            };
            jobs::stop_unjudged_sandboxes(&ctx, healthz_ok).await
        });
    }
    {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                jobs::reconcile_with_chain(&ctx).await;
            }
        });
    }

    let closing = when_told_to_stop()?;
    let lane = |lane, at_once| {
        let ctx = ctx.clone();
        tokio::spawn(serve_lane(
            queue.clone(),
            worker_id.clone(),
            lane,
            at_once,
            closing.clone(),
            move |payload| {
                let ctx = ctx.clone();
                async move { jobs::run(&ctx, payload).await }
            },
        ))
    };
    tokio::try_join!(
        lane(attestor_shared::Lane::Stops, MAX_STOPS_AT_ONCE),
        lane(attestor_shared::Lane::Others, MAX_OTHERS_AT_ONCE),
    )?;
    tracing::info!("every job is done; the worker ends");
    Ok(())
}

/// How many stops this worker runs at once: each ends a cost on its own, and
/// a provider that hangs on eight of them must not hold up the ninth.
const MAX_STOPS_AT_ONCE: usize = 8;

const MAX_OTHERS_AT_ONCE: usize = 16;

fn when_told_to_stop() -> anyhow::Result<tokio::sync::watch::Receiver<bool>> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tell, told) = tokio::sync::watch::channel(false);
    let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    tokio::spawn(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        tracing::info!("told to stop: no new jobs, the ones that run are finished");
        tell.send_replace(true);
    });
    Ok(told)
}

async fn finish_claimed(
    queue: &Arc<dyn attestor_shared::JobQueue>,
    job_id: attestor_shared::JobId,
    kind: &'static str,
    seal_id: attestor_shared::SealId,
    res: Option<anyhow::Result<()>>,
    took: Duration,
) {
    let took_ms = took.as_millis() as u64;
    match res {
        // Reaped while running (logged by run_heartbeating): the reaper
        // owns the row.
        None => {}
        Some(Ok(())) => {
            if let Err(e) = queue.complete(job_id).await {
                tracing::error!(error = %e, %job_id, "failed to mark complete");
            }
            tracing::info!(%job_id, kind, ?seal_id, took_ms, "job done");
        }
        Some(Err(e)) if jobs::is_unsettled(&e) => {
            tracing::error!(error = ?e, %job_id, kind, ?seal_id, "job failed and its stages are still open; left to the reaper");
        }
        Some(Err(e)) if jobs::is_revoked_during_create(&e) => {
            tracing::warn!(
                %job_id,
                kind,
                ?seal_id,
                "job stopped: the agent was stopped, reset or its grant changed while a sandbox was being created, so the new sandbox was discarded"
            );
            let _ = queue.fail(job_id, &e.to_string()).await;
        }
        Some(Err(e)) => {
            tracing::error!(error = ?e, %job_id, kind, ?seal_id, took_ms, "job failed");
            let _ = queue.fail(job_id, &e.to_string()).await;
        }
    }
}

/// Claim and run the jobs of one lane, up to `permits` at a time, each with
/// its own heartbeat. Every claimed job ends with a `job done`, `job failed`
/// or reaped line, so the worker log alone shows whether the queue is
/// drained.
async fn serve_lane<Run, Fut>(
    queue: Arc<dyn attestor_shared::JobQueue>,
    worker_id: String,
    lane: attestor_shared::Lane,
    permits: usize,
    mut closing: tokio::sync::watch::Receiver<bool>,
    run: Run,
) where
    Run: Fn(attestor_shared::JobPayload) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let free = Arc::new(tokio::sync::Semaphore::new(permits));
    while !*closing.borrow() {
        let permit = tokio::select! {
            permit = free.clone().acquire_owned() => permit.expect("the lane's permits are never closed"),
            Ok(_) = closing.wait_for(|told| *told) => break,
        };
        match queue.claim_next(&worker_id, lane).await {
            Ok(Some((job_id, payload))) => {
                let kind = payload.kind();
                let seal_id = payload.seal_id();
                tracing::info!(%job_id, kind, ?seal_id, "claimed job");
                let queue = queue.clone();
                let job = run(payload);
                tokio::spawn(async move {
                    let began = tokio::time::Instant::now();
                    let res =
                        jobs::run_heartbeating(queue.clone(), job_id, JOB_HEARTBEAT, job).await;
                    finish_claimed(&queue, job_id, kind, seal_id, res, began.elapsed()).await;
                    drop(permit);
                });
            }
            Ok(None) => {
                drop(permit);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => {
                drop(permit);
                tracing::warn!(error = %e, "claim error; retry in 2s");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    let _ = free.acquire_many(permits as u32).await;
}

fn init_tracing() {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer())
        .init();
}

async fn build_tee_provider(cfg: &Config) -> anyhow::Result<Arc<dyn TeeKeyProvider>> {
    if cfg.mock_tee {
        let priv_hex = cfg
            .mock_app_private_key
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("MOCK_TEE=true but MOCK_APP_PRIVATE_KEY not set"))?;
        let addr_hex = cfg
            .mock_app_eth_address
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("MOCK_TEE=true but MOCK_APP_ETH_ADDRESS not set"))?;
        Ok(Arc::new(MockTeeKeyProvider::from_env_pair(
            priv_hex, addr_hex,
        )?))
    } else {
        Ok(Arc::new(TappTeeKeyProvider::connect(cfg).await?))
    }
}

async fn build_kms_client(cfg: &Config) -> anyhow::Result<Arc<dyn KmsClient>> {
    if cfg.mock_kms {
        let secret_hex = cfg
            .mock_app_secret
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("MOCK_KMS=true but MOCK_APP_SECRET not set"))?;
        Ok(Arc::new(MockKmsClient::from_hex(secret_hex)?))
    } else {
        Ok(Arc::new(TappKmsClient::connect(cfg).await?))
    }
}

#[cfg(test)]
mod tests {
    use alloy::primitives::Address;
    use attestor_shared::Config;
    use attestor_shared::sandbox_ways::container_env;
    use std::collections::BTreeMap;

    fn test_config() -> Config {
        Config {
            chain_rpc: "http://rpc.local:8545".into(),
            chain_id: 16602,
            agentic_id_addr: "0x00000000000000000000000000000000000000A9"
                .parse()
                .unwrap(),
            canonical_addr: Address::ZERO,
            tapp_registry_addr: Address::ZERO,
            storage_indexer: "http://indexer.local".into(),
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
            pq_keys_enabled: false,
            pq_data_keys_enabled: false,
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
            agent_serve_path: "/hello".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    fn env_map(cfg: &Config) -> BTreeMap<String, String> {
        let env = container_env(cfg);
        let map: BTreeMap<_, _> = env.iter().cloned().collect();
        assert_eq!(
            map.len(),
            env.len(),
            "duplicate key in container env: {env:?}"
        );
        map
    }

    #[test]
    fn container_env_always_carries_every_key() {
        // No registry configured: VERIFIED_FEEDBACK_ADDR is still injected,
        // blank, so a deployer-supplied value cannot pass through.
        let env = env_map(&test_config());
        let keys: Vec<&str> = env.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "AGENTIC_ID_ADDR",
                "CHAIN_RPC_URL",
                "INDEXER_URL",
                "VERIFIED_FEEDBACK_ADDR"
            ]
        );
        assert_eq!(env["VERIFIED_FEEDBACK_ADDR"], "");
        assert_eq!(
            env["AGENTIC_ID_ADDR"],
            "0x00000000000000000000000000000000000000a9"
        );
        assert_eq!(env["CHAIN_RPC_URL"], "http://rpc.local:8545");
        assert_eq!(env["INDEXER_URL"], "http://indexer.local");

        // Registry configured: lowercase 0x-hex.
        let mut cfg = test_config();
        cfg.verified_feedback_addr = Some(
            "0x00000000000000000000000000000000000000B7"
                .parse()
                .unwrap(),
        );
        let env = env_map(&cfg);
        assert_eq!(
            env["VERIFIED_FEEDBACK_ADDR"],
            "0x00000000000000000000000000000000000000b7"
        );
        assert_eq!(env.len(), 4);
    }
}

#[cfg(test)]
mod lane_tests {
    use attestor_shared::traits::{JobQueue, Lane};
    use attestor_shared::types::{JobPayload, SandboxEnvelope};
    use attestor_shared::{JobId, SealId};
    use alloy::primitives::{Address, Bytes};
    use async_trait::async_trait;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    struct LaneQueue {
        pending: Mutex<VecDeque<(JobId, JobPayload)>>,
        done: Mutex<Vec<JobId>>,
        failed: Mutex<Vec<String>>,
    }

    impl LaneQueue {
        fn new(jobs: Vec<JobPayload>) -> Arc<Self> {
            Arc::new(Self {
                pending: Mutex::new(jobs.into_iter().map(|p| (JobId::new_v4(), p)).collect()),
                done: Mutex::new(Vec::new()),
                failed: Mutex::new(Vec::new()),
            })
        }

        async fn done_within_a_second(&self, until: impl Fn(&[JobId]) -> bool) -> bool {
            tokio::time::timeout(Duration::from_secs(1), async {
                while !until(&self.done.lock().unwrap()) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok()
        }
    }

    #[async_trait]
    impl JobQueue for LaneQueue {
        async fn submit(&self, payload: JobPayload) -> anyhow::Result<JobId> {
            let id = JobId::new_v4();
            self.pending.lock().unwrap().push_back((id, payload));
            Ok(id)
        }

        async fn claim_next(
            &self,
            _worker_id: &str,
            lane: Lane,
        ) -> anyhow::Result<Option<(JobId, JobPayload)>> {
            let mut pending = self.pending.lock().unwrap();
            let wanted = |kind: &str| match lane {
                Lane::Stops => kind == "sandbox_stop",
                Lane::Others => kind != "sandbox_stop",
            };
            let at = pending
                .iter()
                .position(|(_, payload)| wanted(payload.kind()));
            Ok(at.map(|at| pending.remove(at).unwrap()))
        }

        async fn complete(&self, job_id: JobId) -> anyhow::Result<()> {
            self.done.lock().unwrap().push(job_id);
            Ok(())
        }

        async fn fail(&self, _job_id: JobId, error: &str) -> anyhow::Result<()> {
            self.failed.lock().unwrap().push(error.to_string());
            Ok(())
        }

        async fn sweep_expired(&self, _older_than_secs: i64) -> anyhow::Result<u64> {
            Ok(0)
        }

        async fn heartbeat(&self, _job_id: JobId) -> anyhow::Result<bool> {
            Ok(true)
        }

        async fn reap(
            &self,
            _abandoned_after_secs: i64,
        ) -> anyhow::Result<Vec<attestor_shared::ReapedJob>> {
            Ok(Vec::new())
        }

        async fn mark_reap_settled(&self, _job_id: JobId) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn stop(seal: [u8; 32]) -> JobPayload {
        JobPayload::SandboxStop {
            seal_id: SealId::from(seal),
            sandbox_envelope: SandboxEnvelope {
                wallet_address: Address::ZERO,
                signed_message_b64: String::new(),
                wallet_signature: Bytes::new(),
            },
            delegation: None,
        }
    }

    fn create(seal: [u8; 32]) -> JobPayload {
        JobPayload::SandboxRecreate {
            seal_id: SealId::from(seal),
            sandbox_envelope: SandboxEnvelope {
                wallet_address: Address::ZERO,
                signed_message_b64: String::new(),
                wallet_signature: Bytes::new(),
            },
        }
    }

    fn never() -> tokio::sync::watch::Receiver<bool> {
        tokio::sync::watch::channel(false).1
    }

    #[tokio::test]
    async fn a_worker_told_to_stop_takes_no_new_job_and_finishes_the_ones_it_has() {
        let queue = LaneQueue::new(vec![create([1; 32]), create([2; 32])]);
        let (tell, told) = tokio::sync::watch::channel(false);
        let (began, mut has_begun) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let lane = tokio::spawn(super::serve_lane(queue.clone(), "worker-test".into(), Lane::Others, 2, told, {
            let release = release.clone();
            move |_payload| {
                let (began, release) = (began.clone(), release.clone());
                async move {
                    began.send(()).unwrap();
                    release.notified().await;
                    Ok(())
                }
            }
        }));
        has_begun.recv().await.unwrap();
        has_begun.recv().await.unwrap();
        tell.send_replace(true);
        queue.submit(create([3; 32])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!lane.is_finished(), "it left two jobs behind");
        release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(1), lane).await.unwrap().unwrap();
        assert_eq!(queue.done.lock().unwrap().len(), 2);
        assert_eq!(queue.pending.lock().unwrap().len(), 1, "the third is left to the next worker");
    }

    #[tokio::test]
    async fn a_hanging_create_does_not_hold_up_another_agents_stop() {
        let queue = LaneQueue::new(vec![create([1; 32]), stop([2; 32])]);
        let others = tokio::spawn(super::serve_lane(
            queue.clone(),
            "worker-others-test".into(),
            Lane::Others,
            1,
            never(),
            |_payload| async { std::future::pending::<anyhow::Result<()>>().await },
        ));
        let stops = tokio::spawn(super::serve_lane(
            queue.clone(),
            "worker-stops-test".into(),
            Lane::Stops,
            8,
            never(),
            |_payload| async { Ok(()) },
        ));
        let stop_done = queue.done_within_a_second(|done| !done.is_empty()).await;
        stops.abort();
        others.abort();
        assert!(
            stop_done,
            "the stop did not finish within a second behind a hanging create"
        );
    }

    #[tokio::test]
    async fn a_stop_that_fails_is_marked_failed_and_the_next_one_runs() {
        let queue = LaneQueue::new(vec![stop([1; 32]), stop([2; 32])]);
        let stops = tokio::spawn(super::serve_lane(
            queue.clone(),
            "worker-stops-test".into(),
            Lane::Stops,
            1,
            never(),
            |payload: JobPayload| async move {
                anyhow::ensure!(payload.seal_id() != SealId::from([1; 32]), "no answer");
                Ok(())
            },
        ));
        let next_done = queue.done_within_a_second(|done| !done.is_empty()).await;
        stops.abort();
        assert!(next_done, "a failed stop holds up the next one");
        assert_eq!(*queue.failed.lock().unwrap(), ["no answer"]);
    }

    #[tokio::test]
    async fn the_ninth_hanging_stop_starts_when_one_ends() {
        let queue = LaneQueue::new(Vec::new());
        let gates = Arc::new(tokio::sync::Mutex::new(
            Vec::<tokio::sync::oneshot::Sender<bool>>::new(),
        ));
        for i in 0..9u8 {
            queue.submit(stop([i; 32])).await.unwrap();
        }
        let started = Arc::new(AtomicUsize::new(0));
        let stops = tokio::spawn(super::serve_lane(
            queue.clone(),
            "worker-stops-test".into(),
            Lane::Stops,
            super::MAX_STOPS_AT_ONCE,
            never(),
            {
                let started = started.clone();
                let gates = gates.clone();
                move |_payload| {
                    let started = started.clone();
                    let gates = gates.clone();
                    async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        let (release, answered) = tokio::sync::oneshot::channel::<bool>();
                        gates.lock().await.push(release);
                        answered.await.map_err(anyhow::Error::from)?;
                        Ok(())
                    }
                }
            },
        ));

        let eight_at_once = tokio::time::timeout(Duration::from_secs(1), async {
            while started.load(Ordering::SeqCst) < 8 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok();
        assert!(eight_at_once, "eight stops must run at once");
        assert_eq!(started.load(Ordering::SeqCst), 8);

        gates.lock().await.pop().unwrap().send(true).unwrap();
        let ninth_taken = tokio::time::timeout(Duration::from_secs(1), async {
            while started.load(Ordering::SeqCst) != 9 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok();
        stops.abort();
        assert!(
            ninth_taken,
            "the ninth stop must start when one of the eight ends"
        );
        assert!(
            queue.done_within_a_second(|done| !done.is_empty()).await,
            "the released stop must be marked done"
        );
    }
}
