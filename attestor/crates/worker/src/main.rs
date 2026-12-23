//! Attestor worker. Consumes jobs from Postgres, drives deploy / sandbox
//! lifecycle actions.

#[cfg(test)]
mod failed_deploy_tests;
mod jobs;
#[cfg(test)]
mod lineage;
mod lost_creates;
mod provision_deadline;
mod sweep;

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

/// `VERIFIED_FEEDBACK_ADDR` value for the container env. Unset → the key is
/// STILL injected, empty: extra_env overrides the deployer-signed payload's
/// env, so a blank keeps an owner-supplied validator from passing through,
/// and sealed reads empty as "no validator" (no X-Agent-Proof, never a
/// fallback to the legacy personal_sign wrap).
fn validator_env(addr: Option<alloy::primitives::Address>) -> String {
    addr.map(|a| format!("{a:#x}")).unwrap_or_default()
}

/// Attestor-injected container env: the container's view of chain / storage /
/// contract config comes from us, not the deployer's payload. Same trust
/// boundary as ATTESTOR_URL. Every key is always present (extra_env overrides
/// the payload env, so an absent key would let a payload value through).
fn container_extra_env(cfg: &Config) -> Vec<(String, String)> {
    attestor_shared::sandbox_ways::container_env(cfg)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();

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

    // KMS for per-seal agentSeal derivation (same source as api).
    let kms = build_kms_client(&cfg).await?;
    attestor_shared::kms::verify_material_honored(kms.as_ref()).await?;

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
        Arc::new(MockStorage::new(&cfg.storage_indexer))
    } else {
        tracing::info!(indexer = %cfg.storage_indexer, "storage: using ZgStorage");
        Arc::new(
            ZgStorage::connect(
                &cfg.chain_rpc,
                cfg.chain_id,
                app_priv,
                cfg.storage_indexer.clone(),
                pool.clone(),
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
            container_extra_env(&cfg),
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

    let placements = attestor_shared::placements::PostgresPlacementRepo::new(pool.clone());
    let placement_queries: std::sync::Arc<dyn attestor_shared::placements::PlacementsQuery> =
        placements.clone();
    let notes: Arc<dyn attestor_shared::placements::CreateNotes> =
        attestor_shared::placements::PostgresCreateNotes::new(pool.clone());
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
        attestor_shared::sandbox_ways::InMemorySpentEnvelopes::new(),
        notes.clone(),
    );
    let sandbox: Arc<dyn SandboxClient> = ways.clone();
    if let Some(broker) = cfg.sandbox_broker.as_ref() {
        match attestor_shared::placements::PlacementsQuery::count_of_other_brokers(
            &*placement_queries,
            &broker.app_id,
        )
        .await
        {
            Ok(0) => {}
            Ok(count) => tracing::error!(
                %count,
                configured = %broker.app_id,
                "placements name a sandbox broker other than the configured one; those sandboxes are unavailable"
            ),
            Err(error) => {
                tracing::warn!(%error, "could not read how many placements name another broker")
            }
        }
    }
    let ctx = Ctx {
        cfg: cfg.clone(),
        crypto,
        chain,
        storage,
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

    // background sweep task — four responsibilities, same 60s tick:
    //  (a) job-queue retention (delete done/failed older than threshold)
    //  (b) job reaper (fail, never requeue, running jobs whose worker
    //      stopped heartbeating and pending relay jobs whose owner envelope
    //      expired; settle the stages an abandoned job left in flight)
    //  (c) provision deadline (flip stuck container_stage=Submitted to
    //      Failed once `now > provision_deadline`, publish events)
    //  (d) heartbeat staleness (reconcile running rows whose sealed runtime
    //      has stopped reporting against their sandbox; see sweep.rs)
    {
        let queue = queue.clone();
        let retention = cfg.job_retention_seconds;
        let deployments = ctx.deployments.clone();
        let events = ctx.events.clone();
        let sandbox = ctx.sandbox.clone();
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
        let mut lost_recency = lost_creates::Recency::new();
        let placements = ctx.placements.clone();
        let lost_creates_ctx = ctx.clone();
        let lost_creates_start = ctx.clone();
        tokio::spawn(async move {
            lost_creates::one_pass(
                &lost_creates_start,
                &lost_creates::Recency::new(),
                chrono::Utc::now().timestamp(),
            )
            .await;
        });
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

                // (b) Job reaper.
                jobs::reap_and_settle(
                    queue.as_ref(),
                    deployments.as_ref(),
                    events.as_ref(),
                    JOB_ABANDONED_AFTER_SECS,
                )
                .await;

                // (c) Provision deadline.
                let now = chrono::Utc::now();
                provision_deadline::reconcile_provision_timeouts(
                    deployments.as_ref(),
                    reaper_ctx.runtime_creates.as_ref(),
                    sandbox.as_ref(),
                    events.as_ref(),
                    now,
                )
                .await;

                let healthz_ok = |sb: String| {
                    let ctx = reaper_ctx.clone();
                    async move {
                        let urls = ctx
                            .placements
                            .get(&sb)
                            .await
                            .ok()
                            .flatten()
                            .map(|placement| placement.preview_urls);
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
                    sandbox.as_ref(),
                    events.as_ref(),
                    &mut reports,
                    &mut account_paths,
                    healthz_ok,
                    now,
                )
                .await;

                let lost_creates_ctx = lost_creates_ctx.clone();
                if tokio::time::timeout(
                    lost_creates::PASS_BUDGET,
                    lost_creates::one_pass(&lost_creates_ctx, &lost_recency, now.timestamp()),
                )
                .await
                .is_err()
                {
                    tracing::warn!(
                        "the pass of lost creations was cut off by its budget; the payers it did not reach wait for the next minute"
                    );
                }
            }
        });
    }

    {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let healthz_ok = |sandbox: String| {
                let ctx = ctx.clone();
                async move {
                    let urls = ctx
                        .placements
                        .get(&sandbox)
                        .await
                        .ok()
                        .flatten()
                        .map(|placement| placement.preview_urls);
                    let url = attestor_shared::agent_card::build_healthz_url(
                        &ctx.cfg.sandbox_proxy_addr,
                        urls.as_ref(),
                        &sandbox,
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

    // polling loop
    loop {
        match queue.claim_next(&worker_id).await {
            Ok(Some((job_id, payload))) => {
                // Every claimed job ends with a `job done`, `job failed` or
                // reaped line, so the worker log alone shows whether the
                // queue is drained.
                let kind = payload.kind();
                let seal_id = payload.seal_id();
                tracing::info!(%job_id, kind, ?seal_id, "claimed job");
                let res = jobs::run_heartbeating(
                    queue.clone(),
                    job_id,
                    JOB_HEARTBEAT,
                    jobs::run(&ctx, payload),
                )
                .await;
                match res {
                    // Reaped while running (logged by run_heartbeating): the
                    // reaper owns the row.
                    None => {}
                    Some(Ok(())) => {
                        if let Err(e) = queue.complete(job_id).await {
                            tracing::error!(error = %e, %job_id, "failed to mark complete");
                        }
                        tracing::info!(%job_id, kind, ?seal_id, "job done");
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
                        tracing::error!(error = ?e, %job_id, kind, ?seal_id, "job failed");
                        let _ = queue.fail(job_id, &e.to_string()).await;
                    }
                }
            }
            Ok(None) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "claim error; retry in 2s");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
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
    use super::{container_extra_env, validator_env};
    use alloy::primitives::Address;
    use attestor_shared::Config;
    use std::collections::BTreeMap;

    #[test]
    fn validator_env_is_lowercase_hex_or_blank() {
        let vf: alloy::primitives::Address = "0x00000000000000000000000000000000000000B7"
            .parse()
            .unwrap();
        assert_eq!(
            validator_env(Some(vf)),
            "0x00000000000000000000000000000000000000b7"
        );
        // Blank, not omitted: the key must still override the payload env.
        assert_eq!(validator_env(None), "");
    }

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
            agent_serve_path: "/hello".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    fn env_map(cfg: &Config) -> BTreeMap<String, String> {
        let env = container_extra_env(cfg);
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
