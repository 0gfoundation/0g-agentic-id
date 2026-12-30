//! Production app identities: local tapp resolves through its live pinned Scan;
//! business authorization and URLs remain on their own contracts.
use crate::{tapp_grpc, Config};
use alloy::{
    primitives::{keccak256, Address, B256, U256},
    sol,
};
use std::{
    future::Future,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::sync::Mutex;

pub const STARTUP_IDENTITY_TIMEOUT: Duration = Duration::from_secs(180);
const STARTUP_IDENTITY_RETRY: Duration = Duration::from_secs(2);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(180);

type IdentityProvider =
    alloy::providers::RootProvider<alloy::transports::http::Http<reqwest::Client>>;

pub(crate) fn identity_provider(
    url: reqwest::Url,
    request_timeout: Duration,
) -> anyhow::Result<IdentityProvider> {
    let transport = crate::chain::rpc_http_transport(url, request_timeout)?;
    let is_local = transport.guess_local();
    Ok(IdentityProvider::new(alloy::rpc::client::RpcClient::new(
        transport, is_local,
    )))
}

async fn snapshot_with_deadline<T>(
    budget: Duration,
    snapshot: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::time::timeout(budget, snapshot)
        .await
        .map_err(|_| anyhow::anyhow!("identity snapshot refresh timed out"))?
}

/// Initialize key material once, then wait for observations and authorization.
/// The one deadline bounds initialization and every readiness attempt, including
/// an RPC that accepts a connection but never returns.
async fn initialize_then_wait<S, T, I, IFut, C, CFut>(
    timeout: Duration,
    retry_interval: Duration,
    initialize: I,
    mut check: C,
) -> anyhow::Result<(S, T)>
where
    S: Clone,
    I: FnOnce() -> IFut,
    IFut: Future<Output = anyhow::Result<S>>,
    C: FnMut(S) -> CFut,
    CFut: Future<Output = anyhow::Result<T>>,
{
    anyhow::ensure!(
        !timeout.is_zero() && !retry_interval.is_zero(),
        "invalid identity startup wait durations"
    );
    let deadline = tokio::time::Instant::now() + timeout;
    let state = tokio::time::timeout_at(deadline, initialize())
        .await
        .map_err(|_| anyhow::anyhow!("identity startup timed out during key initialization"))??;
    let mut attempt = 0u32;
    let mut last_error = "identity readiness was not observed".to_string();
    loop {
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "identity startup timed out after {}s: {}",
                timeout.as_secs_f64(),
                last_error
            );
        }
        attempt += 1;
        match tokio::time::timeout_at(deadline, check(state.clone())).await {
            Ok(Ok(ready)) if tokio::time::Instant::now() < deadline => return Ok((state, ready)),
            Ok(Ok(_)) | Err(_) => {
                anyhow::bail!(
                    "identity startup timed out after {}s: {}",
                    timeout.as_secs_f64(),
                    last_error
                );
            }
            Ok(Err(error)) => {
                last_error = format!("{error:#}");
                tracing::warn!(attempt, error = %last_error, "application identities not ready; waiting before startup");
            }
        }
        let next = (tokio::time::Instant::now() + retry_interval).min(deadline);
        tokio::time::sleep_until(next).await;
    }
}

/// Start both lookups together and drain both before propagating either error,
/// so a fast failure cannot cancel the other app's accepted Scan lookup. Check
/// both leases against the same final time after both lookups succeed.
async fn ready_snapshots<A, S>(
    attestor: A,
    sandbox: S,
) -> anyhow::Result<(Option<AttestorInstance>, Option<Arc<SandboxConnection>>)>
where
    A: Future<Output = anyhow::Result<Option<AttestorInstance>>>,
    S: Future<Output = anyhow::Result<Option<Arc<SandboxConnection>>>>,
{
    let (attestor, sandbox) = tokio::join!(attestor, sandbox);
    let attestor = attestor?;
    let sandbox = sandbox?;
    let now = chrono::Utc::now().timestamp();
    anyhow::ensure!(
        attestor.as_ref().is_none_or(|a| a.expires_at > now + 5)
            && sandbox.as_ref().is_none_or(|s| s.expires_at > now + 5),
        "identity expired before startup readiness completed"
    );
    Ok((attestor, sandbox))
}

#[derive(Clone)]
pub struct StartupIdentities {
    pub app_private_key: [u8; 32],
    pub attestor: Option<Arc<AttestorDiscovery>>,
    pub sandbox: Option<Arc<SandboxDiscovery>>,
}

/// Both binaries share the same bootstrap order. No key fetch occurs inside the
/// readiness retry, and no mock/manual endpoint is used after a production error.
pub async fn initialize_for_startup(
    cfg: &mut Config,
    key_provider: &dyn crate::tee::TeeKeyProvider,
) -> anyhow::Result<StartupIdentities> {
    if !cfg.mock_tee {
        validate_attestor_config(cfg)?;
        if !cfg.mock_sandbox {
            // Validate static sandbox discovery settings before acquiring any key.
            SandboxDiscovery::new(cfg)?;
        }
    }
    let (identities, connection) = initialize_then_wait(
        STARTUP_IDENTITY_TIMEOUT,
        STARTUP_IDENTITY_RETRY,
        || async {
            let app_private_key = key_provider.app_private_key().await?;
            let signer = crate::sandbox::AdminSigner::from_priv(app_private_key)?.address();
            Ok(StartupIdentities {
                app_private_key,
                attestor: if cfg.mock_tee {
                    None
                } else {
                    Some(AttestorDiscovery::new(cfg, signer)?)
                },
                sandbox: if cfg.mock_tee || cfg.mock_sandbox {
                    None
                } else {
                    Some(SandboxDiscovery::new(cfg)?)
                },
            })
        },
        |identities: StartupIdentities| async move {
            let (_, sandbox) = ready_snapshots(
                async {
                    match &identities.attestor {
                        Some(identity) => Ok(Some(identity.snapshot().await?)),
                        None => Ok(None),
                    }
                },
                async {
                    match &identities.sandbox {
                        Some(identity) => Ok(Some(identity.snapshot().await?)),
                        None => Ok(None),
                    }
                },
            )
            .await?;
            Ok(sandbox)
        },
    )
    .await?;
    if let Some(snapshot) = connection {
        cfg.sandbox_provider_addr = Some(snapshot.provider);
        cfg.sandbox_endpoint = snapshot.base_url.clone();
    }
    Ok(identities)
}

fn validate_attestor_config(cfg: &Config) -> anyhow::Result<()> {
    anyhow::ensure!(
        cfg.tapp_socket
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        "production identity resolution requires ATTESTOR_TAPP_SOCKET"
    );
    anyhow::ensure!(
        cfg.app_id.as_deref().is_some_and(|s| !s.trim().is_empty()),
        "ATTESTOR_APP_ID is required"
    );
    anyhow::ensure!(
        cfg.chain_id != 0
            && cfg.tapp_registry_addr != Address::ZERO
            && cfg.agentic_id_addr != Address::ZERO,
        "chain scope, TappRegistry and AgenticID are required"
    );
    let rpc = reqwest::Url::parse(&cfg.chain_rpc)?;
    anyhow::ensure!(
        matches!(rpc.scheme(), "http" | "https") && rpc.host_str().is_some(),
        "ATTESTOR_CHAIN_RPC must be an HTTP(S) RPC URL"
    );
    validate_https_locator(&cfg.attestor_public_url)
}

sol! {
    #[sol(rpc)]
    interface IdentityRegistry {
        struct AppInfo { bytes composeHash; bytes volumesHash; bytes[] imageHashes; address owner; uint256 registeredAt; }
        function getAppInfo(string appId) external view returns (AppInfo info);
    }
    #[sol(rpc)]
    interface ServingIdentity {
        function services(address provider) external view returns (string url, string appId, uint256 pricePerCPUPerMin, uint256 pricePerMemGBPerMin, uint256 createFee);
        function serviceExists(address provider) external view returns (bool);
        function isActiveProvider(address provider) external view returns (bool);
        function kmsBindings(address provider) external view returns (uint256 epoch, bytes32 appIdHash);
        function tappRegistry() external view returns (address);
    }
    #[sol(rpc)]
    interface AttestorAuthorization {
        function instanceBoundAttestorsRequired() external view returns (bool);
        function isTrustedAttestor(address attestor) external view returns (bool);
        function trustedAttestorAppBinding(address attestor) external view returns (address registry, string appId, uint256 registeredAt, address appOwner);
    }
}

/// Authenticated app scope from one SandboxDiscovery snapshot. A node signer
/// is deliberately absent: workloads survive node rotations within this epoch.
#[derive(Clone, Debug)]
pub struct SandboxServiceIdentity {
    pub provider: Address,
    pub chain_id: u64,
    pub registry_address: Address,
    pub app_id: String,
    pub registered_at: u64,
    pub expires_at: i64,
}

impl SandboxServiceIdentity {
    /// The provider instance a container record is compared against.
    pub fn instance(&self) -> crate::ProviderInstance {
        crate::ProviderInstance {
            chain_id: self.chain_id,
            registry_address: self.registry_address,
            app_id: self.app_id.clone(),
            registered_at: self.registered_at,
            signer: self.provider,
        }
    }
}

#[derive(Clone)]
pub struct SandboxConnection {
    pub provider: Address,
    pub base_url: String,
    pub registered_at: u64,
    pub expires_at: i64,
    pub http: reqwest::Client,
}

pub struct SandboxDiscovery {
    cfg: Config,
    // One refresh across callers; a failed refresh never serves an expired snapshot.
    cached: Mutex<Option<Arc<SandboxConnection>>>,
    changes: std::sync::atomic::AtomicU64,
}

/// This attestor's own app instance, as AgenticID currently authorizes it.
/// Checked at startup and before every sandbox create.
#[derive(Clone, Debug)]
pub struct AttestorInstance {
    pub app_id: String,
    pub registered_at: u64,
    pub signer: Address,
    pub expires_at: i64,
}

pub struct AttestorDiscovery {
    cfg: Config,
    signer: Address,
    cached: Mutex<Option<AttestorInstance>>,
    tls_spki: Mutex<SpkiCache>,
}

/// Names the throwaway CSR whose only use is its SPKI hash.
const TLS_KEY_PROBE_DOMAIN: &str = "attestor-tls-pin.invalid";
/// Bound on one `GetAppCsr` call. tapp may wait minutes on its KMS, and the
/// worker's sweep loop, which also runs the job reaper, waits on this call.
const TLS_SPKI_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Minimum time between two reads of the app TLS key once one succeeded.
const TLS_SPKI_REREAD_AFTER: Duration = Duration::from_secs(300);

/// This node's app TLS SPKI hash, read from tapp once and re-read only when a
/// statement does not pin it. Each `GetAppCsr` makes tapp load the TLS key;
/// under `--tls-key-source kms` it derives the key from the KMS and extends a
/// runtime measurement, which stays in the node's attestation evidence until
/// it reboots. So the key is not read per statement check.
struct SpkiCache {
    value: Option<B256>,
    read_at: Option<std::time::Instant>,
    read_timeout: Duration,
}

impl Default for SpkiCache {
    fn default() -> Self {
        Self {
            value: None,
            read_at: None,
            read_timeout: TLS_SPKI_READ_TIMEOUT,
        }
    }
}

impl SpkiCache {
    /// The cached hash, reading it first when there is none yet, or when
    /// `reread` is set (a statement did not pin the cached one) and the last
    /// read is at least [`TLS_SPKI_REREAD_AFTER`] old. A failed re-read keeps
    /// the cached hash.
    async fn get<F, Fut>(
        &mut self,
        reread: bool,
        now: std::time::Instant,
        read: F,
    ) -> anyhow::Result<B256>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<B256>>,
    {
        if let (Some(value), Some(read_at)) = (self.value, self.read_at) {
            if !reread || now.saturating_duration_since(read_at) < TLS_SPKI_REREAD_AFTER {
                return Ok(value);
            }
        }
        let result = match tokio::time::timeout(self.read_timeout, read()).await {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!("tapp app TLS key lookup timed out")),
        };
        match (result, self.value) {
            (Ok(value), previous) => {
                if previous.is_some_and(|p| p != value) {
                    tracing::info!(spki = %value, "attestor tls: this node's app TLS key changed");
                }
                self.value = Some(value);
                self.read_at = Some(now);
                Ok(value)
            }
            (Err(error), Some(previous)) => {
                tracing::warn!(%error, "attestor tls: re-reading this node's app TLS key failed; keeping the cached one");
                self.read_at = Some(now);
                Ok(previous)
            }
            (Err(error), None) => Err(error),
        }
    }
}

impl AttestorDiscovery {
    pub fn new(cfg: &Config, signer: Address) -> anyhow::Result<Arc<Self>> {
        validate_attestor_config(cfg)?;
        anyhow::ensure!(
            signer != Address::ZERO,
            "attestor app signer must not be zero"
        );
        Ok(Arc::new(Self {
            cfg: cfg.clone(),
            signer,
            cached: Mutex::new(None),
            tls_spki: Mutex::new(SpkiCache::default()),
        }))
    }

    pub async fn snapshot(&self) -> anyhow::Result<AttestorInstance> {
        snapshot_with_deadline(SNAPSHOT_TIMEOUT, self.snapshot_inner()).await
    }

    pub async fn keep_ready(self: Arc<Self>) {
        loop {
            tokio::time::sleep(LOOK_AHEAD_EVERY).await;
            renew_ahead(&self.cached, attestor_instance(&self.cfg, self.signer)).await;
        }
    }

    async fn snapshot_inner(&self) -> anyhow::Result<AttestorInstance> {
        let mut cached = self.cached.lock().await;
        if let Some(instance) = &*cached {
            if instance.expires_at > chrono::Utc::now().timestamp() + 30 {
                return Ok(instance.clone());
            }
        }
        let instance = attestor_instance(&self.cfg, self.signer).await?;
        if let Some(previous) = &*cached {
            anyhow::ensure!(
                instance.registered_at == previous.registered_at,
                "attestor registration changed; restart and recreate runtimes"
            );
        }
        *cached = Some(instance.clone());
        Ok(instance)
    }

    /// SHA-256 of this node's app TLS SubjectPublicKeyInfo, the key the
    /// attested HTTPS endpoint serves, as last read from local tapp (see
    /// [`SpkiCache`]). The first call reads it.
    pub async fn tls_spki_sha256(&self) -> anyhow::Result<B256> {
        self.tls_spki
            .lock()
            .await
            .get(false, std::time::Instant::now(), || {
                self.read_tls_spki_sha256()
            })
            .await
    }

    /// The same, read again from tapp because a statement did not pin the
    /// cached hash, at most once per [`TLS_SPKI_REREAD_AFTER`].
    pub async fn reread_tls_spki_sha256(&self) -> anyhow::Result<B256> {
        self.tls_spki
            .lock()
            .await
            .get(true, std::time::Instant::now(), || {
                self.read_tls_spki_sha256()
            })
            .await
    }

    /// One `GetAppCsr` call. tapp answers it from the app's TLS key, which it
    /// loads for the call (under `--tls-key-source kms`, derived from the KMS
    /// and measured into the node's runtime event log); only the public SPKI
    /// hash comes back.
    async fn read_tls_spki_sha256(&self) -> anyhow::Result<B256> {
        use tapp_grpc::proto::{tapp_service_client::TappServiceClient, GetAppCsrRequest};
        let app_id = tapp_grpc::require_app_id(&self.cfg)?;
        let mut client = TappServiceClient::new(tapp_grpc::connect(&self.cfg).await?);
        let response = client
            .get_app_csr(GetAppCsrRequest {
                app_id,
                domain: TLS_KEY_PROBE_DOMAIN.into(),
            })
            .await?
            .into_inner();
        anyhow::ensure!(
            response.success,
            "tapp app TLS key lookup failed: {}",
            response.message
        );
        let hex = response
            .public_key_sha256
            .strip_prefix("0x")
            .unwrap_or(&response.public_key_sha256)
            .to_ascii_lowercase();
        crate::image_attestation::lower_hex32(&hex)
            .ok_or_else(|| anyhow::anyhow!("tapp returned an invalid app TLS SPKI hash"))
    }
}

/// Production relay source: the discovered provider's `/api/attestor-tls`
/// over its pinned client, and this node's own app TLS key.
pub struct DiscoveredTlsSource {
    pub sandbox: Arc<SandboxDiscovery>,
    pub attestor: Arc<AttestorDiscovery>,
}

#[async_trait::async_trait]
impl crate::attestor_tls::StatementSource for DiscoveredTlsSource {
    async fn provider(&self) -> anyhow::Result<Address> {
        Ok(self.sandbox.snapshot().await?.provider)
    }

    async fn fetch(&self, provider: Address) -> anyhow::Result<Vec<u8>> {
        let snapshot = self.sandbox.snapshot().await?;
        anyhow::ensure!(
            snapshot.provider == provider,
            "sandbox provider changed during the statement fetch"
        );
        let mut response = snapshot
            .http
            .get(format!(
                "{}/api/attestor-tls",
                snapshot.base_url.trim_end_matches('/')
            ))
            .timeout(Duration::from_secs(10))
            .send()
            .await?;
        anyhow::ensure!(
            response.status() == reqwest::StatusCode::OK,
            "provider attestor-tls request failed: {}",
            response.status()
        );
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            anyhow::ensure!(
                body.len() <= crate::attestor_tls::MAX_BODY_BYTES,
                "provider attestor-tls response too large"
            );
        }
        Ok(body)
    }

    async fn own_tls_spki(&self) -> anyhow::Result<B256> {
        self.attestor.tls_spki_sha256().await
    }

    async fn reread_own_tls_spki(&self) -> anyhow::Result<B256> {
        self.attestor.reread_tls_spki_sha256().await
    }
}

const LOOK_AHEAD_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
const LOOK_AHEAD_SECS: i64 = 100;

fn is_due(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_none_or(|at| at - now < LOOK_AHEAD_SECS)
}

async fn renew_ahead(
    held: &Mutex<Option<AttestorInstance>>,
    look: impl Future<Output = anyhow::Result<AttestorInstance>>,
) {
    let expires_at = held.lock().await.as_ref().map(|i| i.expires_at);
    if !is_due(expires_at, chrono::Utc::now().timestamp()) {
        return;
    }
    let fresh = match snapshot_with_deadline(SNAPSHOT_TIMEOUT, look).await {
        Ok(fresh) => fresh,
        Err(error) => {
            tracing::warn!(%error, "the attestor's own registration could not be looked up ahead");
            return;
        }
    };
    let mut held = held.lock().await;
    match &*held {
        Some(old) if old.registered_at != fresh.registered_at => {
            tracing::warn!("attestor registration changed; restart and recreate runtimes")
        }
        Some(old) if old.expires_at >= fresh.expires_at => {}
        _ => *held = Some(fresh),
    }
}

impl SandboxDiscovery {
    pub async fn invalidate(&self) {
        self.changes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.cached.lock().await = None;
    }

    pub async fn keep_ready(self: Arc<Self>) {
        loop {
            tokio::time::sleep(LOOK_AHEAD_EVERY).await;
            let changes = self.changes.load(std::sync::atomic::Ordering::SeqCst);
            let expires_at = self.cached.lock().await.as_ref().map(|s| s.expires_at);
            if !is_due(expires_at, chrono::Utc::now().timestamp()) {
                continue;
            }
            match snapshot_with_deadline(SNAPSHOT_TIMEOUT, self.look()).await {
                Ok(snapshot) => {
                    let mut cached = self.cached.lock().await;
                    if self.changes.load(std::sync::atomic::Ordering::SeqCst) == changes {
                        *cached = Some(snapshot);
                    }
                }
                Err(error) => tracing::warn!(%error, "the sandbox provider could not be looked up ahead"),
            }
        }
    }
    pub fn new(cfg: &Config) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(
            cfg.tapp_socket.is_some(),
            "production identity resolution requires ATTESTOR_TAPP_SOCKET"
        );
        anyhow::ensure!(
            cfg.sandbox_app_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "ATTESTOR_SANDBOX_APP_ID is required"
        );
        anyhow::ensure!(
            cfg.sandbox_serving_addr.is_some_and(|a| a != Address::ZERO)
                && cfg.tapp_registry_addr != Address::ZERO,
            "SandboxServing and TappRegistry are required"
        );
        Ok(Arc::new(Self {
            cfg: cfg.clone(),
            cached: Mutex::new(None),
            changes: Default::default(),
        }))
    }

    pub async fn service_identity(&self) -> anyhow::Result<SandboxServiceIdentity> {
        let snapshot = self.snapshot().await?;
        Ok(SandboxServiceIdentity {
            provider: snapshot.provider,
            chain_id: self.cfg.chain_id,
            registry_address: self.cfg.tapp_registry_addr,
            app_id: self
                .cfg
                .sandbox_app_id
                .clone()
                .expect("validated sandbox app id"),
            registered_at: snapshot.registered_at,
            expires_at: snapshot.expires_at,
        })
    }

    pub async fn snapshot(&self) -> anyhow::Result<Arc<SandboxConnection>> {
        snapshot_with_deadline(SNAPSHOT_TIMEOUT, self.snapshot_inner()).await
    }

    async fn snapshot_inner(&self) -> anyhow::Result<Arc<SandboxConnection>> {
        let mut cache = self.cached.lock().await;
        let now = chrono::Utc::now().timestamp();
        if let Some(snapshot) = &*cache {
            if snapshot.expires_at > now + 5 {
                return Ok(snapshot.clone());
            }
        }
        let snapshot = self.look().await?;
        *cache = Some(snapshot.clone());
        Ok(snapshot)
    }

    async fn look(&self) -> anyhow::Result<Arc<SandboxConnection>> {
        let app_id = self.cfg.sandbox_app_id.as_deref().unwrap();
        let resolved = resolve(&self.cfg, app_id).await?;
        let (signer, pins, expires_at) = validate_resolved(
            self.cfg.chain_id,
            self.cfg.tapp_registry_addr,
            app_id,
            &resolved,
            chrono::Utc::now().timestamp(),
        )?;
        let provider = identity_provider(
            self.cfg.chain_rpc.parse()?,
            crate::nonce_submit::RPC_TIMEOUT,
        )?;
        let registry = IdentityRegistry::new(self.cfg.tapp_registry_addr, &provider);
        let serving = ServingIdentity::new(self.cfg.sandbox_serving_addr.unwrap(), &provider);
        let app = registry.getAppInfo(app_id.to_string());
        let (its_registry, service) = (serving.tappRegistry(), serving.services(signer));
        let binding = serving.kmsBindings(signer);
        let (exists, is_active) = (serving.serviceExists(signer), serving.isActiveProvider(signer));
        let (app, its_registry, service, binding, exists, is_active) = tokio::try_join!(
            async { app.call().await },
            async { its_registry.call().await },
            async { service.call().await },
            async { binding.call().await },
            async { exists.call().await },
            async { is_active.call().await },
        )?;
        let app = app.info;
        anyhow::ensure!(
            app.registeredAt == U256::from(resolved.registered_at) && app.owner != Address::ZERO,
            "sandbox registration changed during discovery"
        );
        anyhow::ensure!(
            its_registry._0 == self.cfg.tapp_registry_addr,
            "SandboxServing registry mismatch"
        );
        anyhow::ensure!(
            service.appId == app_id && !service.url.is_empty(),
            "sandbox provider service appId/URL mismatch"
        );
        anyhow::ensure!(exists._0 && is_active._0, "sandbox provider is inactive");
        anyhow::ensure!(
            binding.epoch != U256::ZERO
                && binding.epoch == app.registeredAt
                && binding.appIdHash == keccak256(app_id.as_bytes()),
            "sandbox KMS provider instance mismatch"
        );
        validate_https_locator(&service.url)?;
        let http = pinned_client(pins)?;
        // Authenticate the business endpoint too; management tee_url is not its URL.
        let response = http
            .get(format!("{}/api/info", service.url.trim_end_matches('/')))
            .send()
            .await?;
        anyhow::ensure!(
            response.status().is_success(),
            "sandbox endpoint info request failed: {}",
            response.status()
        );
        let info: serde_json::Value = response.json().await?;
        anyhow::ensure!(
            info["provider_address"]
                .as_str()
                .and_then(|s| s.parse::<Address>().ok())
                == Some(signer),
            "sandbox endpoint reports another provider"
        );
        anyhow::ensure!(
            info["app_id"].as_str() == Some(app_id),
            "sandbox endpoint reports another app"
        );
        // The remote lookup and TLS handshake can outlive the identity TTL.
        // Recheck both instance and freshness before publishing one snapshot.
        let current = registry.getAppInfo(app_id.to_string()).call().await?.info;
        anyhow::ensure!(
            current.registeredAt == app.registeredAt && current.owner == app.owner,
            "sandbox registration changed during discovery"
        );
        anyhow::ensure!(
            expires_at > chrono::Utc::now().timestamp() + 5,
            "sandbox identity expired during discovery"
        );
        Ok(Arc::new(SandboxConnection {
            provider: signer,
            base_url: service.url,
            registered_at: resolved.registered_at,
            expires_at,
            http,
        }))
    }
}

pub async fn resolve(
    cfg: &Config,
    app_id: &str,
) -> anyhow::Result<tapp_grpc::proto::ResolveAppIdentityResponse> {
    use tapp_grpc::proto::{tapp_service_client::TappServiceClient, ResolveAppIdentityRequest};
    let mut client = TappServiceClient::new(tapp_grpc::connect(cfg).await?);
    let response = client
        .resolve_app_identity(ResolveAppIdentityRequest {
            chain_id: cfg.chain_id,
            registry_address: format!("{:#x}", cfg.tapp_registry_addr),
            app_id: app_id.to_string(),
        })
        .await?
        .into_inner();
    anyhow::ensure!(
        response.success,
        "tapp app identity resolution failed: {}",
        response.message
    );
    Ok(response)
}

/// Something said about the app itself, not a lookup that did not work out.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct AgainstTheApp(&'static str);

/// Tapp's `NotFound` says that no node of the app is verified; every other
/// status is about the lookup.
fn is_against_the_app(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<AgainstTheApp>()
            || cause
                .downcast_ref::<tonic::Status>()
                .is_some_and(|status| status.code() == tonic::Code::NotFound)
    })
}

pub(crate) fn validate_resolved(
    chain_id: u64,
    registry: Address,
    app_id: &str,
    response: &tapp_grpc::proto::ResolveAppIdentityResponse,
    now: i64,
) -> anyhow::Result<(Address, Vec<String>, i64)> {
    anyhow::ensure!(
        response.success
            && response.chain_id == chain_id
            && response.registry_address.parse::<Address>()? == registry
            && response.app_id == app_id
            && response.registered_at != 0,
        "resolved identity scope/instance mismatch"
    );
    anyhow::ensure!(
        !response.nodes.is_empty(),
        AgainstTheApp("app has no verified nodes")
    );
    let mut signer = None;
    let mut pins = Vec::new();
    let mut expires = i64::MAX;
    for node in &response.nodes {
        anyhow::ensure!(
            node.expires_at > now + 5
                && node.checked_at <= now + 30
                && node.checked_at >= now - 300
                && node.expires_at <= node.checked_at + 300,
            "resolved app identity is stale"
        );
        anyhow::ensure!(
            node.image_env == "prod",
            AgainstTheApp("production identity requires a production TEE image")
        );
        let pin = node
            .tls_spki_sha256
            .strip_prefix("0x")
            .unwrap_or(&node.tls_spki_sha256);
        anyhow::ensure!(
            pin.len() == 64 && hex::decode(pin).is_ok(),
            "app has no valid TLS SPKI pin"
        );
        // A current standby can have acquired TLS before its stable signer.
        // Validate its observation, but do not route service traffic to it.
        if node.app_signer.is_empty() {
            continue;
        }
        let current: Address = node
            .app_signer
            .parse()
            .map_err(|_| anyhow::anyhow!("app has no valid stable app_signer"))?;
        anyhow::ensure!(
            current != Address::ZERO && signer.is_none_or(|s| s == current),
            AgainstTheApp("nodes disagree on app_signer")
        );
        signer = Some(current);
        pins.push(pin.to_ascii_lowercase());
        expires = expires.min(node.expires_at);
    }
    pins.sort();
    pins.dedup();
    let signer = signer.ok_or_else(|| anyhow::anyhow!("app has no ready stable app_signer"))?;
    Ok((signer, pins, expires))
}

pub fn validate_https_locator(locator: &str) -> anyhow::Result<()> {
    let url = reqwest::Url::parse(locator)?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "business locator must be HTTPS without credentials/query/fragment"
    );
    Ok(())
}

pub fn pinned_client(pins: Vec<String>) -> anyhow::Result<reqwest::Client> {
    anyhow::ensure!(!pins.is_empty(), "no attested TLS pins");
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(crate::pinned_tls::client_config(pins))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(std::time::Duration::from_secs(30))
        .build()?)
}

/// Production must migrate the business contract before using the stable key.
async fn attestor_instance(cfg: &Config, signer: Address) -> anyhow::Result<AttestorInstance> {
    let app_id = tapp_grpc::require_app_id(cfg)?;
    let identity = resolve(cfg, &app_id).await?;
    let (resolved_signer, _pins, expires_at) = validate_resolved(
        cfg.chain_id,
        cfg.tapp_registry_addr,
        &app_id,
        &identity,
        chrono::Utc::now().timestamp(),
    )?;
    anyhow::ensure!(
        signer == resolved_signer,
        "attestor signer differs from its attested app_signer"
    );
    let provider = identity_provider(cfg.chain_rpc.parse()?, crate::nonce_submit::RPC_TIMEOUT)?;
    let auth = AttestorAuthorization::new(cfg.agentic_id_addr, &provider);
    let (required, binding, trusted) = (
        auth.instanceBoundAttestorsRequired(),
        auth.trustedAttestorAppBinding(signer),
        auth.isTrustedAttestor(signer),
    );
    let (required, binding, trusted) = tokio::try_join!(
        async { required.call().await },
        async { binding.call().await },
        async { trusted.call().await },
    )?;
    anyhow::ensure!(
        required._0,
        "AgenticID requires the instance-bound attestor migration"
    );
    anyhow::ensure!(
        binding.registry == cfg.tapp_registry_addr
            && binding.appId == app_id
            && binding.registeredAt == U256::from(identity.registered_at),
        "attestor business authorization is bound to another app instance"
    );
    anyhow::ensure!(
        trusted._0,
        "attestor app instance is no longer authorized"
    );
    anyhow::ensure!(
        expires_at > chrono::Utc::now().timestamp() + 5,
        "attestor identity expired during authorization lookup"
    );
    Ok(AttestorInstance {
        app_id,
        registered_at: identity.registered_at,
        signer,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tee::TeeKeyProvider;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tapp_grpc::proto::{ResolveAppIdentityResponse, ResolvedAppNodeIdentity};

    fn own(registered_at: u64, lasts: i64) -> AttestorInstance {
        AttestorInstance {
            app_id: "attestor".into(),
            registered_at,
            signer: Address::repeat_byte(7),
            expires_at: chrono::Utc::now().timestamp() + lasts,
        }
    }

    async fn held_after(
        held: Option<AttestorInstance>,
        look: impl Future<Output = anyhow::Result<AttestorInstance>>,
    ) -> Option<(u64, i64)> {
        let held = Mutex::new(held);
        renew_ahead(&held, look).await;
        let held = held.lock().await;
        held.as_ref().map(|i| (i.registered_at, i.expires_at))
    }

    #[tokio::test]
    async fn the_attestor_s_own_registration_is_renewed_before_a_create_needs_it() {
        let fresh = own(4, 300);
        let next = (fresh.registered_at, fresh.expires_at);

        let lasts = own(4, LOOK_AHEAD_SECS + 60);
        let asked = async { panic!("asked although the held one lasts") };
        assert_eq!(
            held_after(Some(lasts.clone()), asked).await,
            Some((4, lasts.expires_at))
        );

        let ends = own(4, LOOK_AHEAD_SECS - 10);
        assert_eq!(
            held_after(Some(ends), async { Ok(fresh.clone()) }).await,
            Some(next)
        );
        assert_eq!(held_after(None, async { Ok(fresh) }).await, Some(next));
    }

    #[tokio::test]
    async fn a_look_ahead_never_replaces_the_held_registration_with_a_worse_one() {
        let ends = own(4, LOOK_AHEAD_SECS - 10);
        let kept = Some((4, ends.expires_at));
        let held = || Some(ends.clone());

        assert_eq!(held_after(held(), async { Ok(own(5, 300)) }).await, kept);
        assert_eq!(held_after(held(), async { Ok(own(4, 5)) }).await, kept);
        assert_eq!(
            held_after(held(), async { anyhow::bail!("no answer") }).await,
            kept
        );
        assert_eq!(
            held_after(None, async { anyhow::bail!("no answer") }).await,
            None
        );
    }

    #[tokio::test]
    async fn identity_rpc_deadline_bounds_a_real_silent_http_peer() {
        use alloy::providers::Provider;
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (sent, received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4096];
            // Under load the client's 50 ms deadline can pass before its
            // request is written; it then hangs up and this reads nothing,
            // which bounds the request just the same.
            let _ = socket.read(&mut bytes).await;
            let _ = sent.send(());
            std::future::pending::<()>().await;
            drop(socket);
        });
        // Both production discovery paths use this exact provider factory.
        let provider = identity_provider(url, Duration::from_millis(50)).unwrap();
        let request = tokio::spawn(async move { provider.get_block_number().await });
        tokio::time::timeout(Duration::from_secs(2), received)
            .await
            .unwrap()
            .unwrap();
        let result = tokio::time::timeout(Duration::from_millis(300), request).await;
        server.abort();
        assert!(result
            .expect("identity RPC ignored the HTTP request deadline")
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn the_app_tls_key_is_read_once_and_reread_at_most_every_five_minutes() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let reads = AtomicU64::new(0);
        let key = std::sync::Mutex::new(B256::repeat_byte(1));
        let fail = std::sync::atomic::AtomicBool::new(false);
        let read = || async {
            reads.fetch_add(1, Ordering::SeqCst);
            anyhow::ensure!(!fail.load(Ordering::SeqCst), "tapp down");
            Ok(*key.lock().unwrap())
        };
        let mut cache = SpkiCache::default();
        let t0 = std::time::Instant::now();

        // Nothing cached: a failed read is an error and caches nothing.
        fail.store(true, Ordering::SeqCst);
        assert!(cache.get(false, t0, read).await.is_err());
        fail.store(false, Ordering::SeqCst);
        assert_eq!(
            cache.get(false, t0, read).await.unwrap(),
            B256::repeat_byte(1)
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2);

        // Plain calls never read again, however late.
        let late = t0 + Duration::from_secs(86_400);
        assert_eq!(
            cache.get(false, late, read).await.unwrap(),
            B256::repeat_byte(1)
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2);

        // A re-read waits five minutes after the last read.
        *key.lock().unwrap() = B256::repeat_byte(2);
        let soon = t0 + TLS_SPKI_REREAD_AFTER - Duration::from_secs(1);
        assert_eq!(
            cache.get(true, soon, read).await.unwrap(),
            B256::repeat_byte(1)
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        let due = t0 + TLS_SPKI_REREAD_AFTER;
        assert_eq!(
            cache.get(true, due, read).await.unwrap(),
            B256::repeat_byte(2)
        );
        assert_eq!(
            cache.get(false, due, read).await.unwrap(),
            B256::repeat_byte(2)
        );
        assert_eq!(reads.load(Ordering::SeqCst), 3);

        // A failed re-read keeps the cached key and counts as a read.
        fail.store(true, Ordering::SeqCst);
        let next = due + TLS_SPKI_REREAD_AFTER;
        assert_eq!(
            cache.get(true, next, read).await.unwrap(),
            B256::repeat_byte(2)
        );
        assert_eq!(
            cache.get(true, next, read).await.unwrap(),
            B256::repeat_byte(2)
        );
        assert_eq!(reads.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn an_app_tls_key_read_that_hangs_times_out() {
        let mut cache = SpkiCache {
            read_timeout: Duration::from_millis(10),
            ..SpkiCache::default()
        };
        let hang = || std::future::pending::<anyhow::Result<B256>>();
        let error = cache
            .get(false, std::time::Instant::now(), hang)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    #[tokio::test]
    async fn snapshot_timeout_cancels_refresh_and_releases_its_cache_lock() {
        let cached_lease = chrono::Utc::now().timestamp() + 10;
        let cache = Mutex::new(Some(cached_lease));
        let started = std::sync::atomic::AtomicBool::new(false);
        let result = snapshot_with_deadline(Duration::from_millis(20), async {
            let mut cached = cache.lock().await;
            started.store(true, Ordering::SeqCst);
            // A local tapp request or authorization RPC never responds.
            // Publishing a replacement must happen only after it succeeds.
            std::future::pending::<()>().await;
            *cached = Some(cached_lease + 300);
            Ok(())
        })
        .await;
        assert!(result.unwrap_err().to_string().contains("timed out"));
        assert!(started.load(Ordering::SeqCst));
        let cached = cache
            .try_lock()
            .expect("cancelled refresh retained its lock");
        assert_eq!(*cached, Some(cached_lease), "timeout extended the lease");
    }

    #[tokio::test]
    async fn snapshot_timeout_also_bounds_waiting_for_another_refresh() {
        let cache = Mutex::new(None::<()>);
        let held = cache.lock().await;
        let started = std::sync::atomic::AtomicBool::new(false);
        let result = snapshot_with_deadline(Duration::from_millis(20), async {
            let _cached = cache.lock().await;
            started.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await;
        assert!(result.unwrap_err().to_string().contains("timed out"));
        assert!(!started.load(Ordering::SeqCst));
        drop(held);
        assert!(cache.try_lock().is_ok());
    }

    struct LookupCompletion {
        finished: Arc<std::sync::atomic::AtomicBool>,
        cancelled: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for LookupCompletion {
        fn drop(&mut self) {
            if !self.finished.load(Ordering::SeqCst) {
                self.cancelled.store(true, Ordering::SeqCst);
            }
        }
    }

    async fn slow_lookup<T>(
        gate: Arc<tokio::sync::Barrier>,
        completion: LookupCompletion,
    ) -> anyhow::Result<Option<T>> {
        let _completion = completion;
        gate.wait().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        _completion.finished.store(true, Ordering::SeqCst);
        Ok(None)
    }

    async fn failed_lookup<T>(gate: Arc<tokio::sync::Barrier>) -> anyhow::Result<Option<T>> {
        gate.wait().await;
        anyhow::bail!("fixture Scan returned 429")
    }

    async fn check_lookup_error_drains_other_side(attestor_fails: bool) {
        let gate = Arc::new(tokio::sync::Barrier::new(2));
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let completion = LookupCompletion {
            finished: finished.clone(),
            cancelled: cancelled.clone(),
        };
        let result = if attestor_fails {
            ready_snapshots(failed_lookup(gate.clone()), slow_lookup(gate, completion)).await
        } else {
            ready_snapshots(slow_lookup(gate.clone(), completion), failed_lookup(gate)).await
        };
        assert!(
            result.is_err(),
            "a failed identity lookup must still fail startup"
        );
        assert_eq!(
            result.err().unwrap().to_string(),
            "fixture Scan returned 429"
        );
        assert!(
            finished.load(Ordering::SeqCst),
            "the sibling lookup was cancelled before it could publish its observation"
        );
        assert!(
            !cancelled.load(Ordering::SeqCst),
            "a fast error dropped the accepted sibling lookup"
        );
    }

    #[tokio::test]
    async fn startup_lookup_error_drains_sandbox_before_returning_attestor_error() {
        check_lookup_error_drains_other_side(true).await;
    }

    #[tokio::test]
    async fn startup_lookup_error_drains_attestor_before_returning_sandbox_error() {
        check_lookup_error_drains_other_side(false).await;
    }

    #[tokio::test]
    async fn startup_snapshot_lookups_both_start_before_either_is_released() {
        let gate = Arc::new(tokio::sync::Barrier::new(3));
        let first = gate.clone();
        let second = gate.clone();
        let (ready, _) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                ready_snapshots(
                    async move {
                        first.wait().await;
                        Ok(None)
                    },
                    async move {
                        second.wait().await;
                        Ok(None)
                    },
                ),
                gate.wait(),
            )
        })
        .await
        .expect("both lookups must start concurrently before the barrier opens");
        assert!(ready.is_ok());
    }

    #[tokio::test]
    async fn startup_snapshots_require_both_final_leases_to_exceed_the_margin() {
        let expires_at = chrono::Utc::now().timestamp() + 5;
        let attestor = AttestorInstance {
            app_id: "app".into(),
            registered_at: 1,
            signer: Address::ZERO,
            expires_at,
        };
        let sandbox = Arc::new(SandboxConnection {
            provider: Address::ZERO,
            base_url: String::new(),
            registered_at: 1,
            expires_at,
            http: reqwest::Client::new(),
        });
        for (attestor, sandbox) in [(Some(attestor), None), (None, Some(sandbox))] {
            let result = ready_snapshots(async { Ok(attestor) }, async { Ok(sandbox) }).await;
            match result {
                Err(error) => assert!(error
                    .to_string()
                    .contains("identity expired before startup")),
                Ok(_) => {
                    panic!("neither side may return a lease at or below the five-second margin")
                }
            }
        }
    }

    #[tokio::test]
    async fn startup_wait_retries_until_observation_is_ready() {
        let mut attempts = 0;
        let (state, ready) = initialize_then_wait(
            Duration::from_secs(2),
            Duration::from_millis(1),
            || async { Ok(7u8) },
            |state| {
                attempts += 1;
                let attempt = attempts;
                async move {
                    if attempt < 3 {
                        anyhow::bail!("Scan cache has not observed TLS yet");
                    }
                    Ok(state + 1)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!((state, ready, attempts), (7, 8, 3));
    }

    #[tokio::test]
    async fn startup_wait_bounds_an_unresponsive_readiness_rpc() {
        let error = initialize_then_wait(
            Duration::from_millis(20),
            Duration::from_millis(1),
            || async { Ok(()) },
            |()| std::future::pending::<anyhow::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("identity startup timed out"));
    }

    struct CountingKeyProvider(AtomicUsize);
    #[async_trait::async_trait]
    impl TeeKeyProvider for CountingKeyProvider {
        async fn app_private_key(&self) -> anyhow::Result<[u8; 32]> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok([1; 32])
        }
    }

    #[tokio::test]
    async fn startup_wait_initializes_key_provider_only_once() {
        let provider = CountingKeyProvider(AtomicUsize::new(0));
        let mut attempts = 0;
        let (key, ()) = initialize_then_wait(
            Duration::from_secs(2),
            Duration::from_millis(1),
            || provider.app_private_key(),
            |key| {
                attempts += 1;
                let attempt = attempts;
                async move {
                    assert_eq!(key, [1; 32]);
                    if attempt < 3 {
                        anyhow::bail!("business authorization is not ready");
                    }
                    Ok(())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(key, [1; 32]);
        assert_eq!(attempts, 3);
        assert_eq!(provider.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn startup_wait_also_bounds_unresponsive_key_initialization() {
        let error = initialize_then_wait(
            Duration::from_millis(20),
            Duration::from_millis(1),
            || std::future::pending::<anyhow::Result<()>>(),
            |()| async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("timed out during key initialization"));
    }
    fn response() -> ResolveAppIdentityResponse {
        ResolveAppIdentityResponse {
            success: true,
            chain_id: 16602,
            registry_address: format!("{:#x}", Address::repeat_byte(1)),
            app_id: "sandbox".into(),
            registered_at: 100,
            nodes: vec![ResolvedAppNodeIdentity {
                node_signer: format!("{:#x}", Address::repeat_byte(2)),
                app_signer: format!("{:#x}", Address::repeat_byte(3)),
                tls_spki_sha256: "ab".repeat(32),
                checked_at: 1_000,
                expires_at: 1_300,
                image_env: "prod".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }
    fn check(r: &ResolveAppIdentityResponse) -> anyhow::Result<(Address, Vec<String>, i64)> {
        validate_resolved(16602, Address::repeat_byte(1), "sandbox", r, 1_010)
    }
    #[test]
    fn accepts_one_stable_signer_with_per_node_tls_keys() {
        let mut r = response();
        let mut second = r.nodes[0].clone();
        second.node_signer = format!("{:#x}", Address::repeat_byte(4));
        second.tls_spki_sha256 = "cd".repeat(32);
        second.expires_at = 1_200;
        r.nodes.push(second);
        let (signer, pins, expiry) = check(&r).unwrap();
        assert_eq!(signer, Address::repeat_byte(3));
        assert_eq!(pins.len(), 2);
        assert_eq!(expiry, 1_200);
    }
    #[test]
    fn tls_only_standby_does_not_contribute_service_pins_or_expiry() {
        let mut r = response();
        let mut standby = r.nodes[0].clone();
        standby.node_signer = format!("{:#x}", Address::repeat_byte(4));
        standby.app_signer.clear();
        standby.tls_spki_sha256 = "cd".repeat(32);
        standby.checked_at = 800;
        standby.expires_at = 1_050;
        r.nodes.insert(0, standby.clone());
        let (signer, pins, expiry) = check(&r).unwrap();
        assert_eq!(signer, Address::repeat_byte(3));
        assert_eq!(pins, vec!["ab".repeat(32)]);
        assert_eq!(expiry, 1_300);

        r.nodes = vec![standby];
        assert!(
            check(&r).is_err(),
            "TLS alone cannot authenticate a service signer"
        );
    }
    #[test]
    fn tls_only_standby_does_not_hide_invalid_or_conflicting_nodes() {
        let mutations: [fn(&mut ResolvedAppNodeIdentity); 5] = [
            |n| n.app_signer = "invalid".into(),
            |n| n.app_signer = format!("{:#x}", Address::repeat_byte(9)),
            |n| n.expires_at = 1_000,
            |n| n.image_env = "dev".into(),
            |n| n.tls_spki_sha256 = "bad".into(),
        ];
        for mutate in mutations {
            let mut r = response();
            let mut standby = r.nodes[0].clone();
            standby.app_signer.clear();
            mutate(&mut standby);
            r.nodes.push(standby);
            assert!(check(&r).is_err());
        }
    }
    #[test]
    fn rejects_missing_conflicting_stale_or_wrong_scope_identities() {
        let mutations: [fn(&mut ResolveAppIdentityResponse); 8] = [
            |r| r.chain_id = 1,
            |r| r.app_id = "other".into(),
            |r| r.registered_at = 0,
            |r| r.nodes[0].app_signer.clear(),
            |r| r.nodes[0].expires_at = 1_000,
            |r| r.nodes[0].image_env = "dev".into(),
            |r| r.nodes[0].tls_spki_sha256.clear(),
            |r| {
                let mut n = r.nodes[0].clone();
                n.app_signer = format!("{:#x}", Address::repeat_byte(9));
                r.nodes.push(n);
            },
        ];
        for mutate in mutations {
            let mut r = response();
            mutate(&mut r);
            assert!(check(&r).is_err());
        }
    }
    #[test]
    fn refuses_plaintext_and_ambiguous_locators() {
        for url in [
            "http://service",
            "https://user:pass@service",
            "https://service?q=1",
            "https://service/#x",
        ] {
            assert!(validate_https_locator(url).is_err());
        }
        assert!(validate_https_locator("https://service.example/api").is_ok());
        assert!(pinned_client(Vec::new()).is_err());
    }
}

pub type NowFn = std::sync::Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn unix_now_fn() -> NowFn {
    std::sync::Arc::new(|| chrono::Utc::now().timestamp())
}

pub const BROKER_SILENT: &str = "the sandbox broker does not answer";

const BROKER_SILENT_WINDOW_SECS: i64 = 30;

pub struct BrokerGate {
    silent_until: std::sync::Mutex<Option<i64>>,
    window_secs: i64,
    now: NowFn,
}

impl BrokerGate {
    pub fn new(window_secs: i64, now: NowFn) -> Self {
        Self {
            silent_until: std::sync::Mutex::new(None),
            window_secs,
            now,
        }
    }

    pub fn production(now: NowFn) -> Arc<Self> {
        Arc::new(Self::new(BROKER_SILENT_WINDOW_SECS, now))
    }

    pub fn check(&self) -> anyhow::Result<()> {
        if let Some(until) = *self.silent_until.lock().unwrap() {
            if (self.now)() < until {
                anyhow::bail!(BROKER_SILENT);
            }
        }
        Ok(())
    }

    pub fn answered(&self) {
        *self.silent_until.lock().unwrap() = None;
    }

    pub fn no_answer(&self) {
        let mut silent = self.silent_until.lock().unwrap();
        *silent = Some((self.now)() + self.window_secs);
    }
}

#[derive(Clone)]
pub struct ResolvedPeer {
    pub signer: Address,
    pub client: reqwest::Client,
    pub expires_at: i64,
}

pub type ResolvePeerFn = std::sync::Arc<
    dyn Fn(String) -> futures::future::BoxFuture<'static, anyhow::Result<ResolvedPeer>>
        + Send
        + Sync,
>;

pub(crate) fn broker_client(pins: Vec<String>) -> anyhow::Result<reqwest::Client> {
    anyhow::ensure!(!pins.is_empty(), "no attested TLS pins");
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(crate::pinned_tls::client_config(pins))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .pool_idle_timeout(Duration::from_secs(10))
        .build()?)
}

fn read_capped(
    mut response: reqwest::Response,
    limit: usize,
) -> impl Future<Output = anyhow::Result<Vec<u8>>> {
    async move {
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            anyhow::ensure!(body.len() <= limit, "answer too large");
        }
        Ok(body)
    }
}

#[derive(Clone)]
pub struct BrokerAuthSettings {
    pub cache_margin_secs: i64,
    pub refresh_wait: Duration,
    pub failure_ttl_secs: i64,
    pub background_margin_secs: i64,
    pub mock_lease_secs: i64,
    pub info_timeout: Duration,
    pub healthz_limit: Duration,
    pub lookup_cap: Duration,
    pub body_limit: usize,
    /// How long the identity that was verified last holds for what only ends
    /// or reads something ([`BrokerAuthenticator::known`]), and how long such
    /// a call waits for a new one first.
    pub known_max_age_secs: i64,
    pub known_wait: Duration,
}

impl Default for BrokerAuthSettings {
    fn default() -> Self {
        Self {
            cache_margin_secs: 5,
            refresh_wait: Duration::from_secs(20),
            failure_ttl_secs: 3,
            background_margin_secs: 30,
            mock_lease_secs: 240,
            info_timeout: Duration::from_secs(20),
            healthz_limit: Duration::from_secs(2),
            lookup_cap: Duration::from_secs(20),
            body_limit: 4 * 1024 * 1024,
            known_max_age_secs: 86_400,
            known_wait: Duration::from_millis(1500),
        }
    }
}

#[derive(Clone)]
pub struct CachedAuth {
    pub identity: crate::broker::BrokerIdentity,
    pub client: reqwest::Client,
    pub(crate) generation: u64,
}

struct FailedAuth {
    until: i64,
    message: String,
}

pub(crate) struct Flight<R> {
    result: std::sync::Mutex<Option<Result<R, Arc<anyhow::Error>>>>,
    done: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

/// One line of work that many callers may need at once. The work runs in a
/// task of its own, so a caller that goes away ends nothing and the result
/// is written even when nobody waits any more; everybody who asks meanwhile
/// waits for the same result, each with a limit of its own, and the whole
/// work is capped at `cap`.
pub struct SingleFlight<R> {
    slot: std::sync::Mutex<Option<Arc<Flight<R>>>>,
}

impl<R> Default for SingleFlight<R> {
    fn default() -> Self {
        Self {
            slot: std::sync::Mutex::new(None),
        }
    }
}

impl<R: Clone + Send + 'static> SingleFlight<R> {
    pub(crate) async fn run_once<F>(
        &self,
        limit: Duration,
        cap: Duration,
        work: F,
    ) -> Option<Result<R, Arc<anyhow::Error>>>
    where
        F: FnOnce() -> futures::future::BoxFuture<'static, anyhow::Result<R>> + Send + 'static,
    {
        let flight = {
            let mut slot = self.slot.lock().unwrap();
            match slot.clone() {
                Some(f) if !f.done.load(std::sync::atomic::Ordering::Acquire) => f,
                _ => {
                    let flight = Arc::new(Flight {
                        result: std::sync::Mutex::new(None),
                        done: std::sync::atomic::AtomicBool::new(false),
                        notify: tokio::sync::Notify::new(),
                    });
                    *slot = Some(flight.clone());
                    let task = flight.clone();
                    tokio::spawn(async move {
                        // A task of its own again: a panic in the work ends as
                        // an error here, and the flight still lands.
                        let ended =
                            tokio::spawn(async move { tokio::time::timeout(cap, work()).await })
                                .await;
                        let outcome = match ended {
                            Ok(Ok(outcome)) => outcome.map_err(Arc::new),
                            Ok(Err(_)) => {
                                Err(Arc::new(anyhow::anyhow!("no answer within the time limit")))
                            }
                            Err(broke) => Err(Arc::new(anyhow::anyhow!("the work broke: {broke}"))),
                        };
                        *task.result.lock().unwrap() = Some(outcome);
                        task.done.store(true, std::sync::atomic::Ordering::Release);
                        task.notify.notify_waiters();
                    });
                    flight
                }
            }
        };
        let notified = flight.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let joined = if flight.done.load(std::sync::atomic::Ordering::Acquire) {
            Ok(())
        } else {
            tokio::time::timeout(limit, notified).await
        };
        let done = flight.done.load(std::sync::atomic::Ordering::Acquire);
        if done {
            let mut slot = self.slot.lock().unwrap();
            if slot
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &flight))
            {
                *slot = None;
            }
        }
        match (done, joined.is_ok()) {
            (_, true) | (true, false) => flight.result.lock().unwrap().clone(),
            (false, false) => None,
        }
    }
}

#[cfg(test)]
mod single_flight_tests {
    use super::SingleFlight;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const LIMIT: Duration = Duration::from_millis(400);

    #[tokio::test]
    async fn work_that_panics_is_an_error_and_the_next_call_starts_anew() {
        let flight = SingleFlight::<u32>::default();
        let runs = Arc::new(AtomicUsize::new(0));
        for expected in [None, Some(7)] {
            let runs = runs.clone();
            let outcome = flight
                .run_once(LIMIT, LIMIT, move || {
                    Box::pin(async move {
                        assert_ne!(runs.fetch_add(1, Ordering::SeqCst), 0, "the first run breaks");
                        Ok(7)
                    })
                })
                .await
                .expect("an outcome within the limit");
            assert_eq!(outcome.ok(), expected);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }
}

struct AuthInner {
    app_id: String,
    base_url: String,
    resolve: Option<ResolvePeerFn>,
    gate: Arc<BrokerGate>,
    now: NowFn,
    settings: BrokerAuthSettings,
    cached: std::sync::Mutex<Option<CachedAuth>>,
    /// The identity that was verified last, and when.
    last: std::sync::Mutex<Option<(i64, CachedAuth)>>,
    goes_by_last: std::sync::atomic::AtomicBool,
    failure: std::sync::Mutex<Option<FailedAuth>>,
    flight: SingleFlight<CachedAuth>,
    healthz: SingleFlight<bool>,
    generation: std::sync::atomic::AtomicU64,
}

pub struct BrokerAuthenticator {
    inner: Arc<AuthInner>,
}

impl BrokerAuthenticator {
    pub fn new(
        app_id: String,
        base_url: String,
        resolve: Option<ResolvePeerFn>,
        gate: Arc<BrokerGate>,
        now: NowFn,
        settings: BrokerAuthSettings,
    ) -> Self {
        Self {
            inner: Arc::new(AuthInner {
                app_id,
                base_url,
                resolve,
                gate,
                now,
                settings,
                cached: std::sync::Mutex::new(None),
                last: std::sync::Mutex::new(None),
                goes_by_last: std::sync::atomic::AtomicBool::new(false),
                failure: std::sync::Mutex::new(None),
                flight: SingleFlight::default(),
                healthz: SingleFlight::default(),
                generation: std::sync::atomic::AtomicU64::new(1),
            }),
        }
    }

    pub fn production(
        cfg: &Config,
        broker_app_id: &str,
        broker_url: &str,
        gate: Arc<BrokerGate>,
    ) -> anyhow::Result<Self> {
        let cfg = cfg.clone();
        let resolve: ResolvePeerFn = Arc::new(move |app_id: String| {
            let cfg = cfg.clone();
            Box::pin(async move {
                let resolved = resolve(&cfg, &app_id).await?;
                let (signer, pins, expires_at) = validate_resolved(
                    cfg.chain_id,
                    cfg.tapp_registry_addr,
                    &app_id,
                    &resolved,
                    chrono::Utc::now().timestamp(),
                )?;
                Ok(ResolvedPeer {
                    signer,
                    client: broker_client(pins)?,
                    expires_at,
                })
            })
        });
        Ok(Self::new(
            broker_app_id.to_string(),
            broker_url.trim_end_matches('/').to_string(),
            Some(resolve),
            gate,
            unix_now_fn(),
            BrokerAuthSettings::default(),
        ))
    }

    pub fn gate(&self) -> &Arc<BrokerGate> {
        &self.inner.gate
    }

    pub async fn identity(&self) -> anyhow::Result<crate::broker::BrokerIdentity> {
        Ok(self.authenticated().await?.identity)
    }

    pub async fn authenticated(&self) -> anyhow::Result<CachedAuth> {
        self.authenticated_with(self.inner.settings.refresh_wait)
            .await
    }

    pub async fn authenticated_with(&self, limit: Duration) -> anyhow::Result<CachedAuth> {
        let inner = self.inner.clone();
        inner.gate.check()?;
        if let Some(cached) = fresh_auth(&inner) {
            refresh_behind(&inner, &cached);
            return Ok(cached);
        }
        if let Some(failed) = recent_failure(&inner) {
            anyhow::bail!(failed);
        }
        let lookup = inner.clone();
        match inner
            .flight
            .run_once(limit, inner.settings.lookup_cap, move || {
                Box::pin(auth_lookup(lookup.clone()))
            })
            .await
        {
            Some(Ok(auth)) => Ok(auth),
            Some(Err(cause)) => anyhow::bail!("{cause:#}"),
            None => anyhow::bail!("the sandbox broker's identity did not answer in time"),
        }
    }

    /// For what only ends or reads something: the identity as
    /// [`Self::authenticated`] has it, else the one that was verified last,
    /// for a day. Not after something was said against the app itself, and
    /// not while the broker does not answer.
    pub async fn known(&self) -> anyhow::Result<CachedAuth> {
        let inner = &self.inner;
        if last_known(inner).is_none() {
            return self.authenticated().await;
        }
        // Once nobody can verify the broker, only the first caller waits; the
        // lookups go on behind the others.
        let waits = match inner.goes_by_last.load(Ordering::SeqCst) {
            true => Duration::ZERO,
            false => inner.settings.known_wait,
        };
        let error = match self.authenticated_with(waits).await {
            Ok(auth) => return Ok(auth),
            Err(error) => error,
        };
        inner.gate.check()?;
        let Some(last) = last_known(inner) else {
            return Err(error);
        };
        if !inner.goes_by_last.swap(true, Ordering::SeqCst) {
            tracing::warn!(%error, "the sandbox broker cannot be verified; stops, deletes and reads go by its last identity");
        }
        Ok(last)
    }

    pub async fn note_no_answer(&self, used: u64) {
        let mut cached = self.inner.cached.lock().unwrap();
        if cached
            .as_ref()
            .is_some_and(|current| current.generation == used)
        {
            *cached = None;
        }
        self.inner.gate.no_answer();
    }

    /// Whether the broker itself can still be had: `GET /healthz` at the same
    /// address, on the same pinned client, any status counting as an answer.
    /// One look at a time; callers that wait for it use its outcome. False
    /// when the look got no answer within its limit.
    pub async fn broker_still_answered(&self, cached: &CachedAuth) -> bool {
        let url = format!("{}/healthz", cached.identity.base_url.trim_end_matches('/'));
        let client = cached.client.clone();
        let limit = self.inner.settings.healthz_limit;
        matches!(
            self.inner
                .healthz
                .run_once(limit, limit, move || {
                    Box::pin(async move {
                        Ok(client
                            .get(&url)
                            .timeout(limit)
                            .send()
                            .await
                            .map(|_| ())
                            .is_ok())
                    })
                })
                .await,
            Some(Ok(true))
        )
    }
}

fn now_of(inner: &AuthInner) -> i64 {
    (inner.now)()
}

fn fresh_auth(inner: &Arc<AuthInner>) -> Option<CachedAuth> {
    let now = now_of(inner);
    inner
        .cached
        .lock()
        .unwrap()
        .as_ref()
        .filter(|cached| cached.identity.expires_at > now + inner.settings.cache_margin_secs)
        .cloned()
}

fn last_known(inner: &AuthInner) -> Option<CachedAuth> {
    let now = now_of(inner);
    let last = inner.last.lock().unwrap();
    let (verified_at, auth) = last.as_ref()?;
    (now < verified_at + inner.settings.known_max_age_secs).then(|| auth.clone())
}

fn refresh_behind(inner: &Arc<AuthInner>, cached: &CachedAuth) {
    let left = cached.identity.expires_at - now_of(inner);
    if left > inner.settings.background_margin_secs {
        return;
    }
    let for_work = inner.clone();
    let for_call = inner.clone();
    let wait = inner.settings.refresh_wait;
    let cap = inner.settings.lookup_cap;
    tokio::spawn(async move {
        let _ = for_call
            .flight
            .run_once(wait, cap, move || Box::pin(auth_lookup(for_work.clone())))
            .await;
    });
}

fn recent_failure(inner: &AuthInner) -> Option<String> {
    let now = now_of(inner);
    let mut failure = inner.failure.lock().unwrap();
    match failure.as_ref() {
        Some(failed) if now < failed.until => Some(failed.message.clone()),
        _ => {
            if failure.is_some() {
                *failure = None;
            }
            None
        }
    }
}

fn record_failure(inner: &AuthInner, message: String) {
    *inner.failure.lock().unwrap() = Some(FailedAuth {
        until: now_of(inner) + inner.settings.failure_ttl_secs,
        message,
    });
}

async fn auth_lookup(inner: Arc<AuthInner>) -> anyhow::Result<CachedAuth> {
    match refresh_auth(&inner).await {
        Ok(mut fresh) => {
            *inner.failure.lock().unwrap() = None;
            fresh.generation = inner
                .generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *inner.cached.lock().unwrap() = Some(fresh.clone());
            *inner.last.lock().unwrap() = Some((now_of(&inner), fresh.clone()));
            if inner.goes_by_last.swap(false, Ordering::SeqCst) {
                tracing::info!("the sandbox broker is verified again");
            }
            inner.gate.answered();
            Ok(fresh)
        }
        Err(error) => {
            if is_against_the_app(&error) {
                *inner.cached.lock().unwrap() = None;
                *inner.last.lock().unwrap() = None;
            }
            record_failure(&inner, format!("{error:#}"));
            Err(error)
        }
    }
}

async fn refresh_auth(inner: &Arc<AuthInner>) -> anyhow::Result<CachedAuth> {
    let (declared, client, expires_at) = match &inner.resolve {
        Some(resolve) => {
            let peer = resolve(inner.app_id.clone()).await?;
            let mut last = inner.last.lock().unwrap();
            match last.as_mut() {
                Some((_, last)) if last.identity.signer == peer.signer => {
                    last.client = peer.client.clone();
                }
                _ => *last = None,
            }
            (peer.signer, peer.client, peer.expires_at)
        }
        None => (
            Address::ZERO,
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .pool_idle_timeout(Duration::from_secs(10))
                .build()?,
            now_of(inner) + inner.settings.mock_lease_secs,
        ),
    };
    let url = format!("{}/api/info", inner.base_url.trim_end_matches('/'));
    let response = match client
        .get(&url)
        .timeout(inner.settings.info_timeout)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            inner.gate.no_answer();
            anyhow::bail!(BROKER_SILENT);
        }
    };
    let status = response.status();
    anyhow::ensure!(
        status.is_success(),
        "sandbox broker /api/info answered {status}"
    );
    let body = read_capped(response, inner.settings.body_limit).await?;
    let info: serde_json::Value = serde_json::from_slice(&body)?;
    let named = info["signer"]
        .as_str()
        .and_then(|s| s.parse::<Address>().ok())
        .ok_or_else(|| anyhow::anyhow!("sandbox broker /api/info names no signer"))?;
    let signer = if inner.resolve.is_some() {
        anyhow::ensure!(
            named == declared,
            AgainstTheApp("sandbox broker /api/info names another signer")
        );
        declared
    } else {
        named
    };
    if expires_at <= now_of(inner) + inner.settings.cache_margin_secs {
        anyhow::bail!("sandbox broker identity lease has run out");
    }
    Ok(CachedAuth {
        identity: crate::broker::BrokerIdentity {
            app_id: inner.app_id.clone(),
            signer,
            base_url: inner.base_url.clone(),
            expires_at,
        },
        client,
        generation: 0,
    })
}

#[cfg(test)]
mod broker_identity_tests {
    use super::{
        BrokerAuthSettings, BrokerAuthenticator, BrokerGate, NowFn, ResolvePeerFn, ResolvedPeer,
    };
    use crate::broker_http::standin::{Reaction, Standin};
    use alloy::primitives::Address;
    use futures::future::BoxFuture;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    fn movable_clock() -> (Arc<AtomicI64>, NowFn) {
        let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let time = time.clone();
            Arc::new(move || time.load(Ordering::SeqCst))
        };
        (time, now)
    }

    fn plain_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(500))
            .build()
            .unwrap()
    }

    fn info_body(signer: Address) -> Vec<u8> {
        serde_json::json!({"app_id": "broker-app", "signer": format!("{signer:#x}")})
            .to_string()
            .into_bytes()
    }

    fn fast_settings(lease: i64) -> BrokerAuthSettings {
        BrokerAuthSettings {
            mock_lease_secs: lease,
            info_timeout: Duration::from_millis(300),
            refresh_wait: Duration::from_millis(400),
            ..BrokerAuthSettings::default()
        }
    }

    struct Fixture {
        auth: BrokerAuthenticator,
        resolves: Arc<AtomicUsize>,
        resolved_signer: Arc<Mutex<Address>>,
        info_signer: Arc<Mutex<Address>>,
        server: Standin,
        clock: Arc<AtomicI64>,
    }

    impl Fixture {
        async fn new(info_signer: Address, resolved_signer: Address, lease: i64) -> Fixture {
            let (clock, now) = movable_clock();
            let resolves = Arc::new(AtomicUsize::new(0));
            let resolved_signer = Arc::new(Mutex::new(resolved_signer));
            let info_signer = Arc::new(Mutex::new(info_signer));
            let resolve: ResolvePeerFn = {
                let resolves = resolves.clone();
                let resolved_signer = resolved_signer.clone();
                let clock = clock.clone();
                Arc::new(move |_app_id: String| {
                    let resolves = resolves.clone();
                    let signer = *resolved_signer.lock().unwrap();
                    let clock = clock.clone();
                    Box::pin(async move {
                        resolves.fetch_add(1, Ordering::SeqCst);
                        Ok(ResolvedPeer {
                            signer,
                            client: plain_client(),
                            expires_at: clock.load(Ordering::SeqCst) + lease,
                        })
                    }) as BoxFuture<'static, anyhow::Result<ResolvedPeer>>
                })
            };
            let handler_info = info_signer.clone();
            let handler: crate::broker_http::standin::Handler =
                Arc::new(move |_| Reaction::Answer {
                    status: 200,
                    body: info_body(*handler_info.lock().unwrap()),
                });
            let server = Standin::start(handler).await;
            let auth = BrokerAuthenticator::new(
                "broker-app".into(),
                server.url.clone(),
                Some(resolve),
                Arc::new(BrokerGate::new(30, now.clone())),
                now,
                fast_settings(lease),
            );
            Fixture {
                auth,
                resolves,
                resolved_signer,
                info_signer,
                server,
                clock,
            }
        }
    }

    #[tokio::test]
    async fn an_info_answer_naming_another_signer_is_refused_and_cached_for_three_seconds() {
        let f = Fixture::new(Address::repeat_byte(0x99), Address::repeat_byte(0xb0), 240).await;
        let error = f.auth.identity().await.unwrap_err();
        assert!(error.to_string().contains("another signer"), "{error:#}");
        assert_eq!(f.resolves.load(Ordering::SeqCst), 1);
        let started = Instant::now();
        let error = f.auth.identity().await.unwrap_err();
        assert!(started.elapsed() < Duration::from_millis(150));
        assert!(error.to_string().contains("another signer"), "{error:#}");
        assert_eq!(f.resolves.load(Ordering::SeqCst), 1);
        f.clock.fetch_add(4, Ordering::SeqCst);
        f.auth.identity().await.unwrap_err();
        assert_eq!(f.resolves.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_expired_lease_reads_the_broker_again() {
        let (clock, now) = movable_clock();
        let resolves = Arc::new(AtomicUsize::new(0));
        let lease_secs = Arc::new(Mutex::new(40i64));
        let resolve: ResolvePeerFn = {
            let resolves = resolves.clone();
            let lease_secs = lease_secs.clone();
            let clock = clock.clone();
            Arc::new(move |_app_id: String| {
                let resolves = resolves.clone();
                let lease_secs = lease_secs.clone();
                let clock = clock.clone();
                Box::pin(async move {
                    resolves.fetch_add(1, Ordering::SeqCst);
                    Ok(ResolvedPeer {
                        signer: Address::repeat_byte(0xb0),
                        client: plain_client(),
                        expires_at: clock.load(Ordering::SeqCst) + *lease_secs.lock().unwrap(),
                    })
                }) as BoxFuture<'static, anyhow::Result<ResolvedPeer>>
            })
        };
        let info_signer = Arc::new(Mutex::new(Address::repeat_byte(0xb0)));
        let handler_info = info_signer.clone();
        let handler: crate::broker_http::standin::Handler = Arc::new(move |_| Reaction::Answer {
            status: 200,
            body: info_body(*handler_info.lock().unwrap()),
        });
        let server = Standin::start(handler).await;
        *lease_secs.lock().unwrap() = 40;
        let auth = BrokerAuthenticator::new(
            "broker-app".into(),
            server.url.clone(),
            Some(resolve),
            Arc::new(BrokerGate::new(30, now.clone())),
            now,
            fast_settings(40),
        );
        let first = auth.identity().await.unwrap();
        assert_eq!(first.signer, Address::repeat_byte(0xb0));
        clock.fetch_add(36, Ordering::SeqCst);
        auth.identity().await.unwrap();
        assert_eq!(resolves.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_transport_failure_drops_the_cached_identity_so_a_new_key_is_found_again() {
        let f = Fixture::new(Address::repeat_byte(0xb0), Address::repeat_byte(0xb0), 240).await;
        let first = f.auth.identity().await.unwrap();
        assert_eq!(first.signer, Address::repeat_byte(0xb0));
        *f.resolved_signer.lock().unwrap() = Address::repeat_byte(0xb1);
        *f.info_signer.lock().unwrap() = Address::repeat_byte(0xb1);
        let failed_call_used = f.auth.authenticated().await.unwrap();
        f.auth.note_no_answer(failed_call_used.generation).await;
        f.clock.fetch_add(31, Ordering::SeqCst);
        let second = f.auth.identity().await.unwrap();
        assert_eq!(second.signer, Address::repeat_byte(0xb1));
        assert_eq!(f.resolves.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn twenty_calls_at_once_make_one_resolve() {
        let f = Fixture::new(Address::repeat_byte(0xb0), Address::repeat_byte(0xb0), 240).await;
        let auth = Arc::new(f.auth);
        let mut calls = Vec::new();
        for _ in 0..20 {
            let auth = auth.clone();
            calls.push(tokio::spawn(async move { auth.identity().await }));
        }
        for call in calls {
            assert_eq!(
                call.await.unwrap().unwrap().signer,
                Address::repeat_byte(0xb0)
            );
        }
        assert_eq!(f.resolves.load(Ordering::SeqCst), 1);
        assert_eq!(f.server.count(), 1);
    }

    #[tokio::test]
    async fn a_hanging_peer_ends_at_the_limit_for_callers_and_waiters() {
        let (clock, now) = movable_clock();
        let resolve: ResolvePeerFn = Arc::new(move |_app_id: String| {
            let clock = clock.clone();
            Box::pin(async move {
                Ok(ResolvedPeer {
                    signer: Address::repeat_byte(0xb0),
                    client: plain_client(),
                    expires_at: clock.load(Ordering::SeqCst) + 240,
                })
            }) as BoxFuture<'static, anyhow::Result<ResolvedPeer>>
        });
        let handler: crate::broker_http::standin::Handler = Arc::new(|_| Reaction::Hang);
        let server = Standin::start(handler).await;
        let auth = Arc::new(BrokerAuthenticator::new(
            "broker-app".into(),
            server.url.clone(),
            Some(resolve),
            Arc::new(BrokerGate::new(30, now.clone())),
            now,
            fast_settings(240),
        ));
        let started = Instant::now();
        let mut calls = Vec::new();
        for _ in 0..2 {
            let auth = auth.clone();
            calls.push(tokio::spawn(async move { auth.identity().await }));
        }
        for call in calls {
            assert!(call.await.unwrap().is_err());
        }
        assert!(started.elapsed() < Duration::from_millis(1500));
    }

    #[tokio::test]
    async fn after_a_call_without_an_answer_the_next_ones_fail_fast_for_thirty_seconds() {
        let f = Fixture::new(Address::repeat_byte(0xb0), Address::repeat_byte(0xb0), 40).await;
        f.auth.identity().await.unwrap();
        assert_eq!(f.resolves.load(Ordering::SeqCst), 1);
        f.server.stop();
        f.clock.fetch_add(36, Ordering::SeqCst);
        let started = Instant::now();
        f.auth.identity().await.unwrap_err();
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{started:?}"
        );
        assert_eq!(f.resolves.load(Ordering::SeqCst), 2);
        let started = Instant::now();
        let error = f.auth.identity().await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("the sandbox broker does not answer"),
            "{error:#}"
        );
        assert!(started.elapsed() < Duration::from_millis(50), "{started:?}");
        assert_eq!(f.resolves.load(Ordering::SeqCst), 2);
        f.clock.fetch_add(30, Ordering::SeqCst);
        f.auth.identity().await.unwrap_err();
        assert_eq!(
            f.resolves.load(Ordering::SeqCst),
            3,
            "after the window one call goes out again"
        );
        let handler: crate::broker_http::standin::Handler = Arc::new(|_| Reaction::Answer {
            status: 200,
            body: info_body(Address::repeat_byte(0xb0)),
        });
        let addr = f.server.addr;
        f.server.stop();
        let server = Standin::start_at(handler, addr).await;
        f.clock.fetch_add(30, Ordering::SeqCst);
        assert_eq!(
            f.auth.identity().await.unwrap().signer,
            Address::repeat_byte(0xb0)
        );
        server.stop();
    }

    #[tokio::test]
    async fn without_a_resolver_the_info_answer_names_the_signer_over_http() {
        let (clock, now) = movable_clock();
        let handler: crate::broker_http::standin::Handler = Arc::new(|_| Reaction::Answer {
            status: 200,
            body: info_body(Address::repeat_byte(0x77)),
        });
        let server = Standin::start(handler).await;
        let auth = BrokerAuthenticator::new(
            "broker-app".into(),
            server.url.clone(),
            None,
            Arc::new(BrokerGate::new(30, now.clone())),
            now,
            fast_settings(240),
        );
        let identity = auth.identity().await.unwrap();
        assert_eq!(identity.signer, Address::repeat_byte(0x77));
        assert_eq!(identity.app_id, "broker-app");
        assert_eq!(identity.base_url, server.url);
        assert!(identity.expires_at > clock.load(Ordering::SeqCst));
        server.stop();
    }

    #[tokio::test]
    async fn a_broker_that_answers_any_status_is_not_marked_silent() {
        let f = Fixture::new(Address::repeat_byte(0xb0), Address::repeat_byte(0xb0), 40).await;
        f.auth.identity().await.unwrap();
        let handler: crate::broker_http::standin::Handler = Arc::new(|_| Reaction::Answer {
            status: 500,
            body: b"{}"[..].to_vec(),
        });
        let addr = f.server.addr;
        f.server.stop();
        let server = Standin::start_at(handler, addr).await;
        f.clock.fetch_add(36, Ordering::SeqCst);
        let error = f.auth.identity().await.unwrap_err();
        assert!(!error.to_string().contains("does not answer"), "{error:#}");
        f.clock.fetch_add(4, Ordering::SeqCst);
        f.auth.identity().await.unwrap_err();
        assert_eq!(
            f.resolves.load(Ordering::SeqCst),
            3,
            "a 500 is an answer, so no thirty-second window holds the calls back"
        );
        server.stop();
    }
}

#[cfg(test)]
mod shared_lookup_tests {
    use super::{
        BrokerAuthSettings, BrokerAuthenticator, BrokerGate, NowFn, ResolvePeerFn, ResolvedPeer,
    };
    use crate::broker_http::standin::{Reaction, Standin};
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    fn movable_clock() -> (Arc<AtomicI64>, NowFn) {
        let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let time = time.clone();
            Arc::new(move || time.load(Ordering::SeqCst))
        };
        (time, now)
    }

    fn plain_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(500))
            .build()
            .unwrap()
    }

    fn info_body(signer: alloy::primitives::Address) -> Vec<u8> {
        serde_json::json!({"app_id": "broker-app", "signer": format!("{signer:#x}")})
            .to_string()
            .into_bytes()
    }

    struct LookupFixture {
        auth: Arc<BrokerAuthenticator>,
        resolves: Arc<AtomicUsize>,
        resolved_signer: Arc<Mutex<alloy::primitives::Address>>,
        info_signer: Arc<Mutex<alloy::primitives::Address>>,
        server: Standin,
        clock: Arc<AtomicI64>,
    }

    impl LookupFixture {
        async fn new(
            resolve_delay: Duration,
            info_signer: alloy::primitives::Address,
            lease: i64,
            settings: BrokerAuthSettings,
        ) -> LookupFixture {
            let (clock, now) = movable_clock();
            let resolves = Arc::new(AtomicUsize::new(0));
            let resolved_signer = Arc::new(Mutex::new(info_signer));
            let info_signer = Arc::new(Mutex::new(info_signer));
            let resolve: ResolvePeerFn = {
                let resolves = resolves.clone();
                let resolved_signer = resolved_signer.clone();
                let clock = clock.clone();
                Arc::new(move |_app_id: String| {
                    let resolves = resolves.clone();
                    let signer = *resolved_signer.lock().unwrap();
                    let clock = clock.clone();
                    Box::pin(async move {
                        resolves.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(resolve_delay).await;
                        Ok(ResolvedPeer {
                            signer,
                            client: plain_client(),
                            expires_at: clock.load(Ordering::SeqCst) + lease,
                        })
                    })
                        as futures::future::BoxFuture<'static, anyhow::Result<ResolvedPeer>>
                })
            };
            let handler_info = info_signer.clone();
            let handler: crate::broker_http::standin::Handler =
                Arc::new(move |_| Reaction::Answer {
                    status: 200,
                    body: info_body(*handler_info.lock().unwrap()),
                });
            let server = Standin::start(handler).await;
            let auth = Arc::new(BrokerAuthenticator::new(
                "broker-app".into(),
                server.url.clone(),
                Some(resolve),
                Arc::new(BrokerGate::new(30, now.clone())),
                now,
                settings,
            ));
            LookupFixture {
                auth,
                resolves,
                resolved_signer,
                info_signer,
                server,
                clock,
            }
        }
    }

    fn fast_settings(lease: i64, lookup_cap: Duration) -> BrokerAuthSettings {
        BrokerAuthSettings {
            mock_lease_secs: lease,
            info_timeout: Duration::from_millis(400),
            refresh_wait: Duration::from_millis(500),
            lookup_cap,
            ..BrokerAuthSettings::default()
        }
    }

    #[tokio::test]
    async fn a_caller_that_goes_away_does_not_end_the_lookup_for_the_next_one() {
        let f = LookupFixture::new(
            Duration::from_millis(200),
            alloy::primitives::Address::repeat_byte(0xb0),
            240,
            fast_settings(240, Duration::from_secs(5)),
        )
        .await;
        let started = Instant::now();
        let error = f
            .auth
            .authenticated_with(Duration::from_millis(50))
            .await
            .err()
            .expect("the caller's own limit ends its wait");
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "{started:?}"
        );
        assert_eq!(f.resolves.load(Ordering::SeqCst), 1);
        let identity = f.auth.identity().await.unwrap();
        assert_eq!(
            identity.signer,
            alloy::primitives::Address::repeat_byte(0xb0)
        );
        assert_eq!(
            f.resolves.load(Ordering::SeqCst),
            1,
            "the next caller has the same lookup's result"
        );
        f.server.stop();
    }

    #[tokio::test]
    async fn a_resolve_that_never_returns_errors_at_the_cap_and_a_new_one_starts_after_the_failure_ttl(
    ) {
        let resolves = Arc::new(AtomicUsize::new(0));
        let (clock, now) = movable_clock();
        let resolves_hook = resolves.clone();
        let clock_hook = clock.clone();
        let resolve: ResolvePeerFn = Arc::new(move |_app_id: String| {
            let resolves = resolves_hook.clone();
            let clock = clock_hook.clone();
            Box::pin(async move {
                resolves.fetch_add(1, Ordering::SeqCst);
                let lease = clock.load(Ordering::SeqCst) + 240;
                std::future::pending::<()>().await;
                #[allow(unreachable_code)]
                Ok(ResolvedPeer {
                    signer: alloy::primitives::Address::repeat_byte(0xb0),
                    client: plain_client(),
                    expires_at: lease,
                })
            }) as futures::future::BoxFuture<'static, anyhow::Result<ResolvedPeer>>
        });
        let handler: crate::broker_http::standin::Handler = Arc::new(|_| Reaction::Answer {
            status: 200,
            body: info_body(alloy::primitives::Address::repeat_byte(0xb0)),
        });
        let server = Standin::start(handler).await;
        let auth = Arc::new(BrokerAuthenticator::new(
            "broker-app".into(),
            server.url.clone(),
            Some(resolve),
            Arc::new(BrokerGate::new(30, now.clone())),
            now,
            fast_settings(240, Duration::from_millis(200)),
        ));
        let started = Instant::now();
        let failed = tokio::time::timeout(Duration::from_secs(2), auth.identity()).await;
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "{started:?}"
        );
        let error = failed.expect("the lookup's own limit ends it").unwrap_err();
        assert_eq!(resolves.load(Ordering::SeqCst), 1);
        clock.fetch_add(4, Ordering::SeqCst);
        let second = tokio::time::timeout(Duration::from_secs(2), auth.identity()).await;
        assert_eq!(
            resolves.load(Ordering::SeqCst),
            2,
            "after the failure's three seconds a new lookup starts"
        );
        drop(second);
        drop(error);
        server.stop();
    }

    #[tokio::test]
    async fn a_lease_with_twenty_seconds_left_serves_the_old_identity_and_refreshes_behind_it() {
        let f = LookupFixture::new(
            Duration::from_millis(50),
            alloy::primitives::Address::repeat_byte(0xb0),
            80,
            fast_settings(80, Duration::from_secs(5)),
        )
        .await;
        let first = f.auth.identity().await.unwrap();
        assert_eq!(first.signer, alloy::primitives::Address::repeat_byte(0xb0));
        assert_eq!(f.resolves.load(Ordering::SeqCst), 1);
        f.clock.fetch_add(61, Ordering::SeqCst);
        *f.resolved_signer.lock().unwrap() = alloy::primitives::Address::repeat_byte(0xb1);
        *f.info_signer.lock().unwrap() = alloy::primitives::Address::repeat_byte(0xb1);
        let started = Instant::now();
        let still_old = f.auth.identity().await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(150),
            "{started:?}"
        );
        assert_eq!(
            still_old.signer,
            alloy::primitives::Address::repeat_byte(0xb0)
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        let fresh = f.auth.identity().await.unwrap();
        assert_eq!(fresh.signer, alloy::primitives::Address::repeat_byte(0xb1));
        assert_eq!(
            f.resolves.load(Ordering::SeqCst),
            2,
            "one background refresh, not one per caller"
        );
        f.server.stop();
    }

    #[tokio::test]
    async fn a_failed_call_drops_only_the_identity_it_used_and_not_a_newer_one() {
        let f = LookupFixture::new(
            Duration::from_millis(10),
            alloy::primitives::Address::repeat_byte(0xb0),
            40,
            fast_settings(40, Duration::from_secs(5)),
        )
        .await;
        f.auth.identity().await.unwrap();
        let failed_call_used = f.auth.authenticated().await.unwrap();
        assert_eq!(f.resolves.load(Ordering::SeqCst), 1);
        *f.resolved_signer.lock().unwrap() = alloy::primitives::Address::repeat_byte(0xb1);
        *f.info_signer.lock().unwrap() = alloy::primitives::Address::repeat_byte(0xb1);
        f.clock.fetch_add(11, Ordering::SeqCst);
        let still_old = f.auth.identity().await.unwrap();
        assert_eq!(
            still_old.signer,
            alloy::primitives::Address::repeat_byte(0xb0)
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            f.resolves.load(Ordering::SeqCst),
            2,
            "the lease ran low, so a new lookup ran behind the old identity"
        );
        f.auth.note_no_answer(failed_call_used.generation).await;
        f.clock.fetch_add(31, Ordering::SeqCst);
        *f.resolved_signer.lock().unwrap() = alloy::primitives::Address::repeat_byte(0xb2);
        *f.info_signer.lock().unwrap() = alloy::primitives::Address::repeat_byte(0xb2);
        let identity = f.auth.identity().await.unwrap();
        assert_eq!(
            identity.signer,
            alloy::primitives::Address::repeat_byte(0xb1),
            "the failed call's note ends nothing newer than what it used"
        );
        assert_eq!(
            f.resolves.load(Ordering::SeqCst),
            2,
            "no new lookup was needed"
        );
        drop(failed_call_used);
        f.server.stop();
    }
}

#[cfg(test)]
mod last_identity_tests {
    use super::{
        is_against_the_app, validate_resolved, BrokerAuthSettings, BrokerAuthenticator, BrokerGate,
        NowFn, ResolvePeerFn, ResolvedPeer,
    };
    use crate::broker_http::standin::{Reaction, Standin};
    use crate::tapp_grpc::proto::{ResolveAppIdentityResponse, ResolvedAppNodeIdentity};
    use alloy::primitives::Address;
    use std::sync::atomic::{AtomicI64, AtomicU16, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const DAY: i64 = 86_400;
    const LEASE: i64 = 240;
    const SIGNER: Address = Address::repeat_byte(0xb0);
    const MOVED: Address = Address::repeat_byte(0xb1);

    #[derive(Clone)]
    enum Lookup {
        /// The signer, and the name its client gives itself.
        Finds(Address, &'static str),
        Takes(Duration),
        Fails(fn() -> anyhow::Error),
        Hangs,
    }

    fn peer(signer: Address, name: &str, expires_at: i64) -> anyhow::Result<ResolvedPeer> {
        Ok(ResolvedPeer {
            signer,
            client: reqwest::Client::builder()
                .no_proxy()
                .user_agent(name)
                .build()?,
            expires_at,
        })
    }

    struct Fixture {
        auth: Arc<BrokerAuthenticator>,
        lookup: Arc<Mutex<Lookup>>,
        lookups: Arc<AtomicUsize>,
        clock: Arc<AtomicI64>,
        info_status: Arc<AtomicU16>,
        info_signer: Arc<Mutex<Address>>,
        server: Standin,
    }

    /// A broker verified a moment ago.
    async fn verified(settings: BrokerAuthSettings) -> Fixture {
        let clock = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let clock = clock.clone();
            Arc::new(move || clock.load(Ordering::SeqCst))
        };
        let lookup = Arc::new(Mutex::new(Lookup::Finds(SIGNER, "first")));
        let lookups = Arc::new(AtomicUsize::new(0));
        let resolve: ResolvePeerFn = {
            let (lookup, lookups, clock) = (lookup.clone(), lookups.clone(), clock.clone());
            Arc::new(move |_| {
                lookups.fetch_add(1, Ordering::SeqCst);
                let (outcome, clock) = (lookup.lock().unwrap().clone(), clock.clone());
                Box::pin(async move {
                    let expires_at = clock.load(Ordering::SeqCst) + LEASE;
                    match outcome {
                        Lookup::Finds(signer, name) => peer(signer, name, expires_at),
                        Lookup::Takes(span) => {
                            tokio::time::sleep(span).await;
                            peer(SIGNER, "late", expires_at)
                        }
                        Lookup::Fails(error) => Err(error()),
                        Lookup::Hangs => std::future::pending().await,
                    }
                })
            })
        };
        let info_status = Arc::new(AtomicU16::new(200));
        let info_signer = Arc::new(Mutex::new(SIGNER));
        let server = {
            let (status, signer) = (info_status.clone(), info_signer.clone());
            Standin::start(Arc::new(move |_| Reaction::Answer {
                status: status.load(Ordering::SeqCst),
                body: serde_json::json!({"signer": format!("{:#x}", *signer.lock().unwrap())})
                    .to_string()
                    .into_bytes(),
            }))
            .await
        };
        let auth = Arc::new(BrokerAuthenticator::new(
            "broker-app".into(),
            server.url.clone(),
            Some(resolve),
            Arc::new(BrokerGate::new(30, now.clone())),
            now,
            settings,
        ));
        assert_eq!(auth.identity().await.unwrap().signer, SIGNER);
        Fixture {
            auth,
            lookup,
            lookups,
            clock,
            info_status,
            info_signer,
            server,
        }
    }

    impl Fixture {
        fn later(&self, secs: i64) {
            self.clock.fetch_add(secs, Ordering::SeqCst);
        }

        /// The lease has run out and every new lookup ends like this.
        fn unverified(&self, lookup: Lookup) {
            *self.lookup.lock().unwrap() = lookup;
            self.later(LEASE);
        }

        async fn known(&self) -> Option<Address> {
            let known = self.auth.known().await.ok()?;
            Some(known.identity.signer)
        }
    }

    fn away() -> anyhow::Error {
        tonic::Status::unavailable("the scan is away").into()
    }

    fn node(signer: Address, image_env: &str) -> ResolvedAppNodeIdentity {
        let now = chrono::Utc::now().timestamp();
        ResolvedAppNodeIdentity {
            app_signer: format!("{signer:#x}"),
            tls_spki_sha256: "ab".repeat(32),
            checked_at: now - 10,
            expires_at: now + 200,
            image_env: image_env.into(),
            ..Default::default()
        }
    }

    fn validated(nodes: Vec<ResolvedAppNodeIdentity>) -> anyhow::Error {
        let response = ResolveAppIdentityResponse {
            success: true,
            chain_id: 1,
            registry_address: format!("{:#x}", Address::ZERO),
            app_id: "broker-app".into(),
            registered_at: 7,
            nodes,
            ..Default::default()
        };
        let now = chrono::Utc::now().timestamp();
        validate_resolved(1, Address::ZERO, "broker-app", &response, now).unwrap_err()
    }

    /// Answers and failures that say nothing against the app.
    const ABOUT_THE_LOOKUP: [fn() -> anyhow::Error; 8] = [
        away,
        || tonic::Status::aborted("the scope changed").into(),
        || tonic::Status::failed_precondition("the scan is stale").into(),
        || tonic::Status::deadline_exceeded("too slow").into(),
        || tonic::Status::data_loss("an answer nobody can read").into(),
        || anyhow::anyhow!("no connection to the tapp socket"),
        || anyhow::Error::from(tonic::Status::internal("broken")).context("resolve"),
        || {
            let mut stale = node(SIGNER, "prod");
            stale.checked_at -= 1000;
            stale.expires_at -= 1000;
            validated(vec![stale])
        },
    ];

    const AGAINST_THE_APP: [fn() -> anyhow::Error; 5] = [
        || tonic::Status::not_found("no verified nodes").into(),
        || anyhow::Error::from(tonic::Status::not_found("no verified nodes")).context("resolve"),
        || validated(Vec::new()),
        || validated(vec![node(SIGNER, "dev")]),
        || validated(vec![node(SIGNER, "prod"), node(MOVED, "prod")]),
    ];

    #[tokio::test]
    async fn the_last_identity_holds_for_a_day_after_it_was_verified() {
        for fails in ABOUT_THE_LOOKUP {
            let f = verified(BrokerAuthSettings::default()).await;
            f.unverified(Lookup::Fails(fails));
            assert_eq!(f.known().await, Some(SIGNER), "{:#}", fails());
            assert!(f.auth.identity().await.is_err(), "it is no current one");
            f.later(DAY - LEASE - 1);
            assert_eq!(f.known().await, Some(SIGNER), "{:#}", fails());
            assert!(f.auth.identity().await.is_err(), "it is no current one");
            f.later(1);
            assert_eq!(f.known().await, None, "a day is over: {:#}", fails());
            f.server.stop();
        }
    }

    #[tokio::test]
    async fn a_no_about_the_app_itself_ends_its_last_identity_for_good() {
        for says in AGAINST_THE_APP {
            assert!(is_against_the_app(&says()), "{:#}", says());
            let f = verified(BrokerAuthSettings::default()).await;
            f.unverified(Lookup::Fails(says));
            assert_eq!(f.known().await, None, "{:#}", says());
            *f.lookup.lock().unwrap() = Lookup::Fails(away);
            f.later(10);
            assert_eq!(f.known().await, None, "it does not come back: {:#}", says());
            *f.lookup.lock().unwrap() = Lookup::Finds(SIGNER, "again");
            f.later(10);
            assert_eq!(f.known().await, Some(SIGNER));
            f.server.stop();
        }
        for says in ABOUT_THE_LOOKUP {
            assert!(!is_against_the_app(&says()), "{:#}", says());
        }
    }

    #[tokio::test]
    async fn a_no_ends_an_identity_whose_lease_still_runs() {
        let f = verified(BrokerAuthSettings::default()).await;
        *f.lookup.lock().unwrap() = Lookup::Fails(AGAINST_THE_APP[0]);
        f.later(LEASE - 20);
        assert_eq!(f.known().await, Some(SIGNER), "the lookup runs behind it");
        while f.lookups.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(f.known().await, None);
        assert!(f.auth.identity().await.is_err());
        f.server.stop();
    }

    #[tokio::test]
    async fn another_signer_ends_the_last_identity_also_when_the_broker_says_nothing_of_it() {
        let f = verified(BrokerAuthSettings::default()).await;
        f.info_status.store(503, Ordering::SeqCst);
        f.unverified(Lookup::Finds(SIGNER, "second"));
        assert_eq!(f.known().await, Some(SIGNER), "the same signer goes on");
        f.later(10);
        *f.lookup.lock().unwrap() = Lookup::Finds(MOVED, "third");
        f.known().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(f.known().await, None);
        f.server.stop();

        let f = verified(BrokerAuthSettings::default()).await;
        *f.info_signer.lock().unwrap() = MOVED;
        f.unverified(Lookup::Finds(SIGNER, "second"));
        assert_eq!(f.known().await, None, "the broker itself names another one");
        f.server.stop();
    }

    #[tokio::test]
    async fn new_tls_keys_replace_the_old_ones_of_the_last_identity() {
        let f = verified(BrokerAuthSettings::default()).await;
        f.info_status.store(503, Ordering::SeqCst);
        f.unverified(Lookup::Finds(SIGNER, "second"));
        let known = f.auth.known().await.unwrap();
        known.client.get(&f.server.url).send().await.unwrap();
        let asked_by = f.server.requests.lock().unwrap().last().unwrap().headers["user-agent"].clone();
        assert_eq!(asked_by, "second");
        f.server.stop();
    }

    #[tokio::test]
    async fn only_the_first_waits_while_the_lookup_hangs_and_nobody_after_it_is_back() {
        let settings = BrokerAuthSettings {
            known_wait: Duration::from_millis(1500),
            lookup_cap: Duration::from_millis(2500),
            ..BrokerAuthSettings::default()
        };
        let f = verified(settings).await;
        f.unverified(Lookup::Hangs);
        let started = Instant::now();
        assert_eq!(f.known().await, Some(SIGNER));
        assert!(started.elapsed() >= Duration::from_millis(1400));
        let started = Instant::now();
        for _ in 0..200 {
            assert_eq!(f.known().await, Some(SIGNER));
        }
        assert!(started.elapsed() < Duration::from_millis(1400), "{started:?}");
        assert_eq!(f.lookups.load(Ordering::SeqCst), 2, "one lookup for all");

        *f.lookup.lock().unwrap() = Lookup::Finds(SIGNER, "again");
        tokio::time::sleep(Duration::from_millis(2600)).await;
        f.later(10);
        assert_eq!(f.known().await, Some(SIGNER), "it starts the next lookup");
        let patience = Instant::now() + Duration::from_secs(10);
        while f.auth.known().await.unwrap().identity.expires_at < f.clock.load(Ordering::SeqCst) {
            assert!(Instant::now() < patience, "the lookup behind never ended");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(f.auth.identity().await.unwrap().signer, SIGNER);

        f.unverified(Lookup::Takes(Duration::from_millis(200)));
        let known = f.auth.known().await.unwrap().identity;
        let now = f.clock.load(Ordering::SeqCst);
        assert!(known.expires_at > now, "a current one is waited for again");
        f.server.stop();
    }

    #[tokio::test]
    async fn a_silent_broker_is_asked_by_nobody_also_with_its_last_identity() {
        let f = verified(BrokerAuthSettings::default()).await;
        f.unverified(Lookup::Fails(away));
        let used = f.auth.known().await.unwrap();
        f.auth.note_no_answer(used.generation).await;
        let error = f.auth.known().await.err().expect("the way is closed");
        assert_eq!(error.to_string(), super::BROKER_SILENT);
        f.later(30);
        assert_eq!(f.known().await, Some(SIGNER), "and open again after it");
        f.server.stop();
    }

    #[tokio::test]
    async fn a_broker_never_verified_has_no_last_identity() {
        let f = verified(BrokerAuthSettings::default()).await;
        let never = BrokerAuthenticator::new(
            "broker-app".into(),
            f.server.url.clone(),
            Some(Arc::new(|_| Box::pin(async { Err(away()) }))),
            f.auth.gate().clone(),
            super::unix_now_fn(),
            BrokerAuthSettings::default(),
        );
        assert!(never.known().await.is_err());
        f.server.stop();
    }
}
