//! Env-driven configuration.

use alloy::primitives::Address;

/// A deployable framework + the sealed image that carries its runtime.
/// `image` omitted → the framework runs on the default `sandbox_snapshot`.
/// Served by GET /config so the SDK resolves the image at deploy time.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Framework {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub image: Option<String>,
}

/// Capabilities of this release, attached to configured snapshots. Attestor and
/// all advertised sealed runtimes are upgraded together; routes live in the registry.
/// Advertised whether or not the request copy of a model key is enabled
/// (`secret_env_enabled`): they describe the images, which take model keys
/// from the credential set either way.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InferenceCapability {
    pub image: String,
    pub providers: Vec<String>,
    /// The credential binding versions the image's sealed understands (2:
    /// provider-bound, 3: route-bound), for a model key in the credential set
    /// and in the request alike.
    pub secret_env_versions: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub chain_rpc: String,
    pub chain_id: u64,
    pub agentic_id_addr: Address,
    /// Fixed canonical ERC-8004 registry the AgenticID contract is bound to.
    /// The identity events Registered / URIUpdated are emitted here (not on
    /// agentic_id_addr) after the canonical binding, so the indexer must also
    /// watch this address. On 0G Galileo: 0x8004a818bfb912233c491871b3d84c89a494bd9e.
    pub canonical_addr: Address,
    pub tapp_registry_addr: Address,

    pub storage_indexer: String,

    pub sandbox_endpoint: String,
    /// When true, worker uses `MockSandbox` (logs only). When false, it
    /// talks to `sandbox_endpoint` over HTTP and relays the user envelope.
    pub mock_sandbox: bool,

    /// Base URL the attestor advertises to sandbox containers. Written
    /// into the sandbox create body as `env.ATTESTOR_URL` so the container
    /// knows where to call `/provision` and `/status`. Required in non-mock
    /// mode; in mock mode it's ignored.
    pub attestor_public_url: String,

    pub db_url: String,
    pub bind: String,

    /// Seconds to keep completed/failed jobs before sweep. Default 3600 (1h).
    pub job_retention_seconds: i64,

    /// Dev toggle. When true, the attestor's EOA key comes from
    /// `mock_app_private_key` instead of the tapp runtime.
    pub mock_tee: bool,
    /// Hex-encoded 32-byte secp256k1 private key, only used when
    /// `mock_tee` is true.
    pub mock_app_private_key: Option<String>,
    /// Hex-encoded 20-byte Ethereum address corresponding to
    /// `mock_app_private_key`. Env schema mirrors 0g-sandbox/tapp — the
    /// mock provider validates the match at startup.
    pub mock_app_eth_address: Option<String>,

    /// When true, all three binaries use `MockKmsClient`. When false,
    /// they use `TappKmsClient` (gRPC to tapp-server's `GetSecretResource`).
    pub mock_kms: bool,
    /// Hex-encoded 32-byte secret the mock KMS derives every agentSeal from,
    /// only used when `mock_kms=true`. Env schema mirrors
    /// `MOCK_APP_PRIVATE_KEY` for TEE.
    pub mock_app_secret: Option<String>,

    /// When true, the worker uses `MockStorage` (keccak256 stand-in for
    /// merkle root, no upload). When false, it uses `ZgStorage` against
    /// the upstream 0g-storage Rust SDK.
    pub mock_storage: bool,

    // ── tapp-server gRPC (for TEE key fetch and KMS secret fetch) ────
    /// Host for tapp-server gRPC. Default `host.docker.internal`, which
    /// reaches the Docker host via `host-gateway`.
    pub tapp_ip: String,
    /// Port for tapp-server gRPC. Default 50051.
    pub tapp_port: u16,
    /// Optional unix socket path for tapp-server gRPC (e.g.
    /// `/run/tapp/tapp.sock`). When set it takes precedence over
    /// `tapp_ip`/`tapp_port`, which are then ignored. Mount the socket into
    /// the container to use it, keeping the TEE-key/KMS RPCs off any TCP port.
    pub tapp_socket: Option<String>,
    /// App identifier registered in TappRegistry. Shared by `GetAppSigner`
    /// (stable business EOA) and `GetSecretResource` (per-seal agentSeal keys). Required when
    /// either `mock_tee=false` or `mock_kms=false`. Also in `/config`, for
    /// whoever checks this attestor's code against the registry.
    pub app_id: Option<String>,

    // ── The apps an agent depends on (TappRegistry + SandboxServing) ──
    //
    // The KMS this attestor derives keys from, and the sandbox provider it
    // launches containers on for whoever pays from a deposit. Only that
    // payer acknowledges an app (`TappRegistry.acknowledgeApps`), and only
    // the provider's: SandboxServing settles nothing without it. The
    // frontend reads `SandboxServing.services[provider]` for url / pricing /
    // createFee.
    //
    // All four fields are Option so mock / dev setups keep working; a check
    // whose field is unset is off.
    /// Tapp appId of the KMS attestor derives its master secret from.
    pub kms_app_id: Option<String>,
    /// Tapp appId of the sandbox provider attestor launches containers on.
    pub sandbox_app_id: Option<String>,
    /// Provider address registered in SandboxServing — the frontend reads
    /// `services[this]` to render its pricing / service URL.
    pub sandbox_provider_addr: Option<Address>,
    /// The broker that sells sandboxes to 0G accounts (`crate::broker`).
    /// None: sandboxes are paid from a deposit at `sandbox_app_id` only.
    pub sandbox_broker: Option<SandboxBroker>,
    /// Storage that agents' owners pay from their 0G accounts
    /// (`crate::account_service`). None: every agent's data is stored as
    /// before, and nobody is asked for a card.
    pub storage_accounts: Option<StorageAccounts>,
    /// SandboxServing contract address. Separate from TappRegistry; holds
    /// the per-provider business state (price schedule, service URL).
    pub sandbox_serving_addr: Option<Address>,
    /// DEPRECATED ReputationRegistry fork bound to this AgenticID. Served on
    /// GET /config purely so clients (SDK env bootstrap) can discover the
    /// full environment from one URL — the attestor itself never calls it.
    /// New SDKs use `verified_feedback_addr` instead.
    pub reputation_registry_addr: Option<Address>,
    /// VerifiedFeedbackRegistry PROXY bound to this AgenticID (TEE marks over
    /// the canonical ERC-8004 reputation registry, which SDKs discover FROM
    /// it via getCanonicalReputation). Served on GET /config like its
    /// siblings, AND injected into every newly created container as
    /// `VERIFIED_FEEDBACK_ADDR`: it is the ServeProof validator, i.e. the
    /// sealed proxy signs keccak256(0x19 ‖ 0x00 ‖ this ‖ proofHash) (EIP-191
    /// version 0x00), so proofs redeem only at this address. None (unset,
    /// blank or the zero address) → /config serves null, the container gets a
    /// blank value and emits no X-Agent-Proof. The attestor never writes to
    /// it; worker and api make one view call at startup
    /// (`chain::check_verified_feedback_anchor`): its getIdentityRegistry()
    /// must equal `agentic_id_addr`, else startup fails. Parsed strictly: a
    /// non-empty value that is not an address fails startup.
    pub verified_feedback_addr: Option<Address>,
    /// FeedbackBatcher — EIP-7702 delegate making the SDK's feedback flow
    /// atomic. Advertise ONLY on 7702-enabled chains: the SDK treats its
    /// presence as "the atomic path works here". Discovery-only.
    pub feedback_batcher_addr: Option<Address>,
    /// CloneGate — the cloning satellite of AgenticID (issue #133). The
    /// attestor CALLS this one: contract-mode /clone mints through it, so do
    /// owner-mode clones once it is 1.2.0+, and `/merge/keys` reads its
    /// `mergeAllowed`. Unset = contract-mode cloning and merge keys disabled;
    /// owner-mode clones mint through registerWithSeal.
    pub clone_gate_addr: Option<Address>,
    /// StandardCloneAuthorizer — the OFFICIAL stock clone policy. Discovery
    /// only (the attestor never calls it): publishers' tooling resolves
    /// `authorizer <id> standard` through this instead of hand-copying the
    /// address from DEPLOYMENT.md.
    pub standard_clone_authorizer_addr: Option<Address>,
    /// TEEDataVerifier bound to this AgenticID. Same /config-discovery
    /// purpose as `reputation_registry_addr`.
    pub tee_data_verifier_addr: Option<Address>,
    /// Whether this instance serves the web console at all. false =
    /// headless: only the HTTP API (SDK surface) is exposed; "/" and
    /// static assets 404. Default true.
    pub console_enabled: bool,
    pub console_origins: Vec<String>,
    /// Whether the sealed images this attestor launches open a sealed
    /// secret env (`SEAL_SECRET_ENV`, issue #166). When true, GET /config
    /// advertises `secret_env_scheme` and the SDK seals the owner's inference
    /// key to the agent's agentSeal key (see `GET /agent-seal-pubkey`) instead
    /// of signing it into the create envelope in clear. Turn it on only once
    /// every image in `sandbox_snapshot` / `frameworks` reads SEAL_SECRET_ENV:
    /// an older image ignores it and boots without a key. Default false.
    pub secret_env_enabled: bool,

    /// Env: `ATTESTOR_PQ_KEYS_ENABLED` (opt-in). Hand each agent its
    /// post-quantum root with `/provision` (only in a hybrid answer). Needs
    /// version-2 KMS keys: tapp-server >= 0.12.0 and a KMS cluster with K,
    /// checked at startup (`kms::verify_v2_available`).
    pub pq_keys_enabled: bool,
    /// Env: `ATTESTOR_PQ_DATA_KEYS_ENABLED` (opt-in). Data keys go on chain sealed
    /// to agentSeal and the agent's ML-KEM key together: a mint seals them so, and
    /// `/provision` tells sealed to, which also moves an agent that has ECIES ones
    /// to new data keys. Needs `pq_keys_enabled`. One way: a sealed that cannot
    /// open hybrid keys no longer starts such an agent, so turn it on only once
    /// every such version is delisted.
    pub pq_data_keys_enabled: bool,
    /// Advertised to clients via GET /config as `cli_latest` — the newest
    /// published CLI/SDK version. Empty → not advertised. Set per release.
    pub cli_latest: String,
    /// Free-text release note shown by an older CLI alongside the update
    /// hint (operator-written per release; e.g. "added: /clear · breaking:
    /// none"). Empty → no note.
    pub cli_notes: String,
    /// The release file (`ATTESTOR_RELEASES_FILE`, see `releases.rs`):
    /// served on GET /releases, matched against each agent's image for
    /// owners, and the source of release emails. Empty → no releases.
    pub releases_file: String,
    /// Sandbox snapshot identifier the attestor instantiates new agent
    /// containers from (passed into the sandbox `create` envelope's
    /// `snapshot` field) when the framework entry names no image of its own.
    /// Bumping this points new deploys at a newer sealed-runtime image
    /// without code changes.
    pub sandbox_snapshot: String,

    /// Public-port allowlist injected into every sandbox `create` body as
    /// 0g-sandbox's `publicPorts` (0g-sandbox#57). When non-empty, only these
    /// ports are publicly reachable via the preview proxy; all others fall
    /// back to Daytona auth (SSH 22222 / toolbox 2280 / any stray container
    /// port). Sealed agents serve on `agent_serve_port` (8080), so the
    /// operator MUST include it. Empty (default) = don't send the field =
    /// today's all-ports-public behavior, which is also the ONLY safe setting
    /// against a provider still on stock Daytona (it 502s an unknown field).
    /// This is the env switch for the feature: turn it on only once the
    /// provider runs the 0g-daytona fork images.
    pub sandbox_public_ports: Vec<u16>,

    /// The framework agents run on, with the sealed image that carries its
    /// runtime: `0g-harness` (sealed/images/harness); `image` omitted →
    /// `sandbox_snapshot`. The name is validated pre-mint at the deploy edge,
    /// and the list is served by GET /config so the SDK finds the image.
    pub frameworks: Vec<Framework>,

    /// EIP-1559 priority fee (tip, gwei) set on every attestor-sent tx.
    /// Must be ≥ the chain's minimum (0G testnet enforces 2 gwei).
    pub chain_priority_fee_gwei: u64,
    /// EIP-1559 max fee per gas (gwei) cap. Must be ≥ priority fee +
    /// expected baseFee.
    pub chain_max_fee_gwei: u64,

    /// Indexer: block to start scanning from when no checkpoint exists.
    /// Set to the AgenticID deployment block for full reconstruction.
    /// Unset → first run starts at `latest - 128`.
    pub indexer_start_block: Option<u64>,

    /// OSS object key prefix. The deploy flow writes AgentCard JSON and
    /// images under `{oss_key_prefix}/<sealId>/card.json` etc. so multiple
    /// AgenticID deployments sharing a bucket don't collide. Conventionally
    /// set to `0x<agentic_id_addr>`.
    pub oss_key_prefix: String,

    // ── Agent runtime endpoints ─────────────────────────────────────
    //
    // Two distinct endpoints exposed by every deployed agent container,
    // reachable via the sandbox proxy:
    //   http://{port}-{sandbox_id}.{sandbox_proxy_addr}{path}
    // where `sandbox_proxy_addr` is a bare `host:port` string (e.g.
    // `sandbox.example:4000`). Caller is responsible for any
    // wildcard-DNS suffix (.nip.io / real domain); the attestor just
    // prepends `{port}-{sandbox_id}.` as the subdomain.
    //
    // - **Serve**:     public service entry the agent exposes (e.g.
    //                  `/hello`). Goes into AgentCard.url, which is
    //                  published on chain via tokenURI. Anyone calling
    //                  the agent uses this. (Renamed from "A2A" — the
    //                  ERC-8004 spec uses "A2A" for the AgentCard itself,
    //                  not the runtime endpoint.)
    // - **Dashboard**: owner-only operator view. Used by the deploy
    //                  console (My Agents detail page) — never written
    //                  on chain.
    //
    // Two ports are configurable but in most setups they're the same
    // (one process listening, two paths).
    pub sandbox_proxy_addr: String,
    pub agent_serve_port: u16,
    pub agent_serve_path: String,
    pub agent_dashboard_port: u16,
    pub agent_dashboard_path: String,
}

const STORAGE_FLOWS: [(u64, Address); 2] = [
    (16602, alloy::primitives::address!("22e03a6a89b950f1c82ec5e74f8eca321a105296")),
    (16661, alloy::primitives::address!("62d4144db0f0a6fbbaeb6296c785c71b3d57c526")),
];

pub fn storage_flow_addr(chain_id: u64) -> anyhow::Result<Option<Address>> {
    storage_flow(chain_id, std::env::var("ATTESTOR_STORAGE_FLOW_ADDR").ok().as_deref())
}

fn storage_flow(chain_id: u64, named: Option<&str>) -> anyhow::Result<Option<Address>> {
    match named.map(str::trim) {
        Some(named) if !named.is_empty() => named
            .parse()
            .map(Some)
            .map_err(|e| anyhow::anyhow!("ATTESTOR_STORAGE_FLOW_ADDR: {e}")),
        _ => Ok(STORAGE_FLOWS.iter().find(|(id, _)| *id == chain_id).map(|(_, flow)| *flow)),
    }
}

impl Config {
    /// Supported framework names only — the deploy edge validates the
    /// binding's name against this (images are the SDK's concern at signing).
    pub fn framework_names(&self) -> Vec<String> {
        self.frameworks.iter().map(|f| f.name.clone()).collect()
    }

    pub fn from_env() -> anyhow::Result<Self> {
        let _ = dotenvy::dotenv();
        let chain_id: u64 = env("ATTESTOR_CHAIN_ID")?.parse()?;
        Ok(Self {
            chain_rpc: env("ATTESTOR_CHAIN_RPC")?,
            chain_id,
            agentic_id_addr: env("ATTESTOR_AGENTIC_ID_ADDR")?.parse()?,
            // Canonical ERC-8004 registry. Derived from chainId (all mainnets
            // share one CREATE2 address, all testnets another), with an optional
            // explicit override for local/anvil or new chains. The wrong address
            // can deploy a *different* contract on the other network type, so we
            // never silently default to a single hardcoded value.
            canonical_addr: match env_opt("ATTESTOR_CANONICAL_8004_ADDR") {
                Some(s) => s.parse()?,
                None => default_canonical_8004(chain_id)?,
            },
            tapp_registry_addr: env("ATTESTOR_TAPP_REGISTRY_ADDR")?.parse()?,

            storage_indexer: env("ATTESTOR_STORAGE_INDEXER")?,

            sandbox_endpoint: env_opt("ATTESTOR_SANDBOX_ENDPOINT").unwrap_or_default(),
            mock_sandbox: env_opt("MOCK_SANDBOX")
                .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
                .unwrap_or(true),

            attestor_public_url: env_opt("ATTESTOR_PUBLIC_URL").unwrap_or_default(),

            db_url: env("ATTESTOR_DB_URL")?,
            bind: env_opt("ATTESTOR_BIND").unwrap_or_else(|| "0.0.0.0:8080".to_string()),
            job_retention_seconds: env_opt("ATTESTOR_JOB_RETENTION_SECONDS")
                .and_then(|s| s.parse().ok())
                .unwrap_or(3600),
            mock_tee: env_opt("MOCK_TEE")
                .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
                .unwrap_or(false),
            mock_app_private_key: env_opt("MOCK_APP_PRIVATE_KEY"),
            mock_app_eth_address: env_opt("MOCK_APP_ETH_ADDRESS"),
            mock_kms: env_opt("MOCK_KMS")
                .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
                .unwrap_or(true),
            mock_app_secret: env_opt("MOCK_APP_SECRET"),
            mock_storage: env_opt("MOCK_STORAGE")
                .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
                .unwrap_or(true),
            tapp_ip: env_opt("ATTESTOR_TAPP_IP")
                .unwrap_or_else(|| "host.docker.internal".to_string()),
            tapp_port: env_opt("ATTESTOR_TAPP_PORT")
                .and_then(|s| s.parse().ok())
                .unwrap_or(50051),
            tapp_socket: env_opt("ATTESTOR_TAPP_SOCKET").filter(|s| !s.is_empty()),
            app_id: env_opt("ATTESTOR_APP_ID"),
            kms_app_id: env_opt("ATTESTOR_KMS_APP_ID"),
            sandbox_app_id: env_opt("ATTESTOR_SANDBOX_APP_ID"),
            sandbox_provider_addr: env_opt("ATTESTOR_SANDBOX_PROVIDER_ADDR")
                .and_then(|s| s.parse().ok()),
            sandbox_serving_addr: env_opt("ATTESTOR_SANDBOX_SERVING_ADDR")
                .and_then(|s| s.parse().ok()),
            sandbox_broker: SandboxBroker::parse(
                env_opt("ATTESTOR_SANDBOX_BROKER_APP_ID"),
                env_opt("ATTESTOR_SANDBOX_BROKER_URL"),
                env_opt("ATTESTOR_SANDBOX_IMAGE_HASHES"),
            )?,
            storage_accounts: StorageAccounts::parse(env_opt)?,
            reputation_registry_addr: env_opt("ATTESTOR_REPUTATION_ADDR")
                .and_then(|s| s.parse().ok()),
            // Strict, unlike its discovery-only siblings: this one becomes the
            // containers' ServeProof validator, so a typo must fail startup
            // rather than silently turn proofs off fleet-wide.
            verified_feedback_addr: env_opt_addr("ATTESTOR_VERIFIED_FEEDBACK_ADDR")?,
            feedback_batcher_addr: env_opt("ATTESTOR_FEEDBACK_BATCHER_ADDR")
                .and_then(|s| s.parse().ok()),
            clone_gate_addr: env_opt("ATTESTOR_CLONE_GATE_ADDR").and_then(|s| s.parse().ok()),
            standard_clone_authorizer_addr: env_opt("ATTESTOR_STANDARD_CLONE_AUTHORIZER_ADDR")
                .and_then(|s| s.parse().ok()),
            tee_data_verifier_addr: env_opt("ATTESTOR_TEE_VERIFIER_ADDR")
                .and_then(|s| s.parse().ok()),
            console_enabled: env_opt("ATTESTOR_CONSOLE_ENABLED")
                .map(|v| !matches!(v.to_lowercase().as_str(), "false" | "0" | "off" | "no"))
                .unwrap_or(true),
            console_origins: env_opt("ATTESTOR_CONSOLE_ORIGINS")
                .map(|v| {
                    v.split(',')
                        .map(|o| o.trim().to_string())
                        .filter(|o| !o.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            secret_env_enabled: parse_opt_in(env_opt("ATTESTOR_SECRET_ENV_ENABLED").as_deref()),
            pq_keys_enabled: parse_opt_in(env_opt("ATTESTOR_PQ_KEYS_ENABLED").as_deref()),
            pq_data_keys_enabled: parse_opt_in(env_opt("ATTESTOR_PQ_DATA_KEYS_ENABLED").as_deref()),
            cli_latest: env_opt("ATTESTOR_CLI_LATEST").unwrap_or_default(),
            cli_notes: env_opt("ATTESTOR_CLI_NOTES").unwrap_or_default(),
            releases_file: env_opt("ATTESTOR_RELEASES_FILE").unwrap_or_default(),
            sandbox_snapshot: env_opt("ATTESTOR_SANDBOX_SNAPSHOT")
                .unwrap_or_else(|| "0g-test-sealed".to_string()),
            sandbox_public_ports: env_opt("ATTESTOR_SANDBOX_PUBLIC_PORTS")
                .map(|s| {
                    s.split(',')
                        .filter_map(|p| p.trim().parse::<u16>().ok())
                        .collect()
                })
                .unwrap_or_default(),
            // `ATTESTOR_FRAMEWORKS=0g-harness:0g-sealed-harness` — `name[:image]`
            // per entry; legacy `ATTESTOR_SUPPORTED_FRAMEWORKS` (names only) is a
            // fallback so a not-yet-migrated deployment keeps working.
            frameworks: parse_frameworks(
                env_opt("ATTESTOR_FRAMEWORKS").or_else(|| env_opt("ATTESTOR_SUPPORTED_FRAMEWORKS")),
            )?,
            chain_priority_fee_gwei: env_opt("ATTESTOR_PRIORITY_FEE_GWEI")
                .and_then(|s| s.parse().ok())
                .unwrap_or(2),
            chain_max_fee_gwei: env_opt("ATTESTOR_MAX_FEE_GWEI")
                .and_then(|s| s.parse().ok())
                .unwrap_or(10),
            indexer_start_block: env_opt("ATTESTOR_INDEXER_START_BLOCK")
                .and_then(|s| s.parse().ok()),
            oss_key_prefix: env_opt("OSS_KEY_PREFIX").unwrap_or_else(|| {
                // Default: namespace by contract address so a shared bucket
                // across deployments doesn't collide.
                format!(
                    "0x{}",
                    hex::encode(
                        env("ATTESTOR_AGENTIC_ID_ADDR")
                            .ok()
                            .and_then(|s| s.parse::<Address>().ok())
                            .map(|a| a.into_array())
                            .unwrap_or_default()
                    )
                )
            }),
            sandbox_proxy_addr: env("ATTESTOR_SANDBOX_PROXY_ADDR")?,
            agent_serve_port: env_opt("ATTESTOR_AGENT_SERVE_PORT")
                .and_then(|s| s.parse().ok())
                .unwrap_or(8080),
            agent_serve_path: env_opt("ATTESTOR_AGENT_SERVE_PATH")
                .unwrap_or_else(|| "/hello".to_string()),
            agent_dashboard_port: env_opt("ATTESTOR_AGENT_DASHBOARD_PORT")
                .and_then(|s| s.parse().ok())
                .unwrap_or(8080),
            agent_dashboard_path: env_opt("ATTESTOR_AGENT_DASHBOARD_PATH")
                .unwrap_or_else(|| "/dashboard".to_string()),
        })
    }
}

/// The sandbox broker this deployment orders from (`ATTESTOR_SANDBOX_BROKER_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxBroker {
    /// Its TappRegistry app id: whoever answers at `url` must prove to be it.
    pub app_id: String,
    pub url: String,
    /// `ATTESTOR_SANDBOX_IMAGE_HASHES`, a JSON object of snapshot name to
    /// `sha256:<64 hex>`. Providers name the same image differently, so a
    /// create of a snapshot listed here asks the broker for its image; one
    /// that is not listed is asked for by name.
    pub image_hashes: std::collections::BTreeMap<String, String>,
}

impl SandboxBroker {
    fn parse(
        app_id: Option<String>,
        url: Option<String>,
        image_hashes: Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        let set = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let image_hashes = match set(image_hashes) {
            None => Default::default(),
            Some(raw) => {
                let hashes: std::collections::BTreeMap<String, String> = serde_json::from_str(&raw)
                    .map_err(|e| anyhow::anyhow!("ATTESTOR_SANDBOX_IMAGE_HASHES: {e}"))?;
                for (snapshot, hash) in &hashes {
                    anyhow::ensure!(
                        hash.strip_prefix("sha256:")
                            .and_then(crate::image_attestation::lower_hex32)
                            .is_some(),
                        "ATTESTOR_SANDBOX_IMAGE_HASHES: {snapshot:?} must be sha256:<64 lowercase hex>"
                    );
                }
                hashes
            }
        };
        match (set(app_id), set(url)) {
            (None, None) => Ok(None),
            (Some(app_id), Some(url)) => Ok(Some(Self {
                app_id,
                url: url.trim_end_matches('/').to_string(),
                image_hashes,
            })),
            _ => anyhow::bail!(
                "ATTESTOR_SANDBOX_BROKER_APP_ID and ATTESTOR_SANDBOX_BROKER_URL go together"
            ),
        }
    }
}

/// Where storage paid from 0G accounts is bought (`ATTESTOR_ACCOUNT_*`,
/// `ATTESTOR_STORAGE_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageAccounts {
    /// The account service.
    pub account_url: String,
    /// The domain its sign-in texts name: its console's host.
    pub signin_domain: String,
    /// The storage service every key signs its requests to.
    pub relayer: String,
    /// The contract that names the storage service's deployment. It is part of
    /// what is signed, so it is set here and never taken from the relayer.
    pub payouts: Address,
    /// What a card is offered with unless its giver says otherwise, a month.
    pub card_micros: i64,
}

impl StorageAccounts {
    pub const CARD_MICROS: i64 = 1_000_000;

    fn parse(env: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<Self>> {
        const TOGETHER: [&str; 4] = [
            "ATTESTOR_ACCOUNT_URL",
            "ATTESTOR_ACCOUNT_SIGNIN_DOMAIN",
            "ATTESTOR_STORAGE_V2_RELAYER",
            "ATTESTOR_STORAGE_V2_PAYOUTS",
        ];
        let set = |key: &str| {
            env(key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let [account_url, signin_domain, relayer, payouts] = TOGETHER.map(set);
        let (account_url, signin_domain, relayer, payouts) =
            match (account_url, signin_domain, relayer, payouts) {
                (None, None, None, None) => return Ok(None),
                (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
                _ => anyhow::bail!("{} go together", TOGETHER.join(", ")),
            };
        anyhow::ensure!(
            !signin_domain.contains(['/', ' ', '@']),
            "ATTESTOR_ACCOUNT_SIGNIN_DOMAIN must be a host, not a URL"
        );
        let url = |key: &str, raw: String| -> anyhow::Result<String> {
            let parsed = reqwest::Url::parse(&raw).map_err(|e| anyhow::anyhow!("{key}: {e}"))?;
            let safe = match parsed.scheme() {
                "https" => true,
                "http" => names_this_machine(&parsed),
                _ => false,
            };
            anyhow::ensure!(
                safe && parsed.query().is_none(),
                "{key} must be an https URL, or http to a loopback address"
            );
            Ok(raw.trim_end_matches('/').to_string())
        };
        let card_micros = match set("ATTESTOR_STORAGE_CARD_MICROS") {
            None => Self::CARD_MICROS,
            Some(raw) => raw
                .parse()
                .ok()
                .filter(|micros| *micros > 0)
                .ok_or_else(|| {
                    anyhow::anyhow!("ATTESTOR_STORAGE_CARD_MICROS must be a whole number above 0")
                })?,
        };
        Ok(Some(Self {
            account_url: url(TOGETHER[0], account_url)?,
            signin_domain,
            relayer: url(TOGETHER[2], relayer)?,
            payouts: parse_opt_addr(TOGETHER[3], Some(&payouts))?
                .ok_or_else(|| anyhow::anyhow!("{} is empty", TOGETHER[3]))?,
            card_micros,
        }))
    }
}

/// `localhost` or a loopback address: nobody else reads what goes there.
fn names_this_machine(url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Canonical ERC-8004 IdentityRegistry address, keyed by chainId. ERC-8004 is
/// deployed via CREATE2, so all mainnets share one vanity address and all
/// testnets another. The testnet address also exists on 0G mainnet but resolves
/// to a DIFFERENT contract (v0.0.1), so binding to the wrong one fails silently
/// — selection MUST be by chainId, never a single hardcoded default.
fn default_canonical_8004(chain_id: u64) -> anyhow::Result<Address> {
    let addr = match chain_id {
        16661 | 1 => "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432", // 0G / Ethereum mainnet
        16602 | 11155111 => "0x8004A818BFB912233c491871b3d84c89A494BD9e", // 0G Galileo / Ethereum Sepolia
        other => anyhow::bail!(
            "no known canonical ERC-8004 address for chainId {other}; set ATTESTOR_CANONICAL_8004_ADDR explicitly"
        ),
    };
    Ok(addr.parse()?)
}

/// The `secret_env_scheme` value GET /config advertises when
/// `secret_env_enabled`: the SDK seals `{"v":1,"owner",env}` with ECIES to
/// the agentSeal public key and ships it as `env.SEAL_SECRET_ENV`; sealed
/// opens it after /provision (sealed/internal/secretenv). A new wire format
/// gets a new value, so an older SDK never sends what an image cannot open.
pub const SECRET_ENV_SCHEME: &str = "agent-seal-ecies-v1";

/// An opt-in flag: only an explicit true/1/on/yes enables it; unset, empty
/// or anything else leaves it off (a typo must not enable a feature the
/// images may not support).
fn parse_opt_in(raw: Option<&str>) -> bool {
    raw.map(|v| {
        matches!(
            v.trim().to_lowercase().as_str(),
            "true" | "1" | "on" | "yes"
        )
    })
    .unwrap_or(false)
}

fn env(key: &str) -> anyhow::Result<String> {
    std::env::var(key).map_err(|_| anyhow::anyhow!("missing env var: {key}"))
}

fn env_opt(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

// The release deploys attestor and its configured sealed images together.
// Only configured images are advertised; explicit unknown images remain unsupported.
fn runtime_capabilities(default_image: &str, frameworks: &[Framework]) -> Vec<InferenceCapability> {
    let mut images: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    if !default_image.trim().is_empty() {
        images.insert(
            default_image.to_string(),
            vec!["openai".into(), "anthropic".into()],
        );
    }
    for framework in frameworks {
        let formats: &[&str] = match framework.name.as_str() {
            "0g-harness" => &["openai", "anthropic"],
            _ => continue,
        };
        let image = framework.image.as_deref().unwrap_or(default_image);
        if image.trim().is_empty() {
            continue;
        }
        images
            .entry(image.to_string())
            .and_modify(|current| current.retain(|f| formats.contains(&f.as_str())))
            .or_insert_with(|| formats.iter().map(|f| (*f).to_string()).collect());
    }
    images
        .into_iter()
        .map(|(image, formats)| InferenceCapability {
            image,
            formats,
            providers: vec!["0g-compute".into(), "openai".into(), "anthropic".into()],
            secret_env_versions: vec![1, 2, 3],
        })
        .collect()
}

impl Config {
    pub fn inference_capabilities(&self) -> Vec<InferenceCapability> {
        runtime_capabilities(&self.sandbox_snapshot, &self.frameworks)
    }
}

/// An optional address env var, parsed strictly: unset, blank or the zero
/// address → None, but a non-empty value that is not an address is a startup
/// error (a typo must not silently read as "unset"). The zero address names
/// no contract, so it is treated as "unset" rather than served and injected
/// as if it were one.
fn env_opt_addr(key: &str) -> anyhow::Result<Option<Address>> {
    parse_opt_addr(key, env_opt(key).as_deref())
}

fn parse_opt_addr(key: &str, raw: Option<&str>) -> anyhow::Result<Option<Address>> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => s
            .parse::<Address>()
            .map(|a| (a != Address::ZERO).then_some(a))
            .map_err(|e| anyhow::anyhow!("invalid {key}={s:?}: {e}")),
    }
}

/// Framework names sealed ships an adapter for.
const KNOWN_FRAMEWORKS: [&str; 1] = ["0g-harness"];

/// Parse `ATTESTOR_FRAMEWORKS`: a comma list of `name[:image]` entries.
/// `image` omitted → `None` (caller falls back to sandbox_snapshot). Empty /
/// `None` → `[0g-harness]` (an empty list would reject every deploy). `dsh`
/// is refused: startup renames every `dsh` row to `0g-harness` (schema.sql),
/// so a configuration still advertising `dsh` would no longer match those
/// agents and would point new ones at the old image. A retired framework is
/// refused: its agents are created on 0g-harness. A name sealed has no
/// adapter for is logged.
fn parse_frameworks(raw: Option<String>) -> anyhow::Result<Vec<Framework>> {
    let frameworks = parse_framework_entries(raw);
    if frameworks.iter().any(|f| f.name == "dsh") {
        anyhow::bail!(
            "ATTESTOR_FRAMEWORKS names `dsh`, which is now `0g-harness`: rename the entry and point it at the 0g-harness image"
        );
    }
    // LEGACY(framework-migration)
    if let Some(f) = frameworks
        .iter()
        .find(|f| crate::retired_frameworks::is_retired(&f.name))
    {
        anyhow::bail!(
            "ATTESTOR_FRAMEWORKS names `{}`, a retired framework: its agents are created on 0g-harness, so list `0g-harness:<its image>` alone",
            f.name
        );
    }
    for framework in &frameworks {
        if !KNOWN_FRAMEWORKS.contains(&framework.name.as_str()) {
            tracing::error!(
                framework = %framework.name,
                known = ?KNOWN_FRAMEWORKS,
                "ATTESTOR_FRAMEWORKS names a framework sealed has no adapter for"
            );
        }
    }
    Ok(frameworks)
}

fn parse_framework_entries(raw: Option<String>) -> Vec<Framework> {
    let parsed: Vec<Framework> = raw
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|f| !f.is_empty())
                .map(|f| {
                    let (name, image) = f.split_once(':').unwrap_or((f, ""));
                    let image = image.trim();
                    Framework {
                        name: name.trim().to_string(),
                        image: (!image.is_empty()).then(|| image.to_string()),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    if parsed.is_empty() {
        vec![Framework {
            name: "0g-harness".to_string(),
            image: None,
        }]
    } else {
        parsed
    }
}

#[cfg(test)]
mod storage_flow_tests {
    use super::*;

    #[test]
    fn each_network_pays_its_own_contract_unless_another_is_named() {
        let of = |chain, named| storage_flow(chain, named).unwrap().map(|a| format!("{a:#x}"));
        let testnet = Some("0x22e03a6a89b950f1c82ec5e74f8eca321a105296".to_string());
        assert_eq!(of(16602, None), testnet);
        assert_eq!(of(16602, Some("  ")), testnet);
        assert_eq!(of(16661, None).as_deref(), Some("0x62d4144db0f0a6fbbaeb6296c785c71b3d57c526"));
        assert_eq!(of(31337, None), None);
        let other = "0x00000000000000000000000000000000000000aa";
        assert_eq!(of(16661, Some(other)).as_deref(), Some(other));
        assert!(storage_flow(16661, Some("the flow")).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sandbox_broker_is_an_app_id_and_a_url_together() {
        let parse = |app: Option<&str>, url: Option<&str>, hashes: Option<&str>| {
            SandboxBroker::parse(
                app.map(str::to_string),
                url.map(str::to_string),
                hashes.map(str::to_string),
            )
        };
        assert_eq!(parse(None, None, None).unwrap(), None);
        assert_eq!(parse(Some(" "), Some(""), Some("")).unwrap(), None);
        assert!(parse(Some("broker"), None, None).is_err());
        assert!(parse(None, Some("https://broker.test"), None).is_err());

        let hash = format!("sha256:{}", "ab".repeat(32));
        let broker = parse(
            Some(" broker "),
            Some("https://broker.test/"),
            Some(&format!(r#"{{"0g-harness-v3":"{hash}"}}"#)),
        )
        .unwrap()
        .unwrap();
        assert_eq!(broker.app_id, "broker");
        assert_eq!(broker.url, "https://broker.test");
        assert_eq!(broker.image_hashes["0g-harness-v3"], hash);

        for bad in [
            "[]".to_string(),
            r#"{"a":1}"#.to_string(),
            r#"{"a":"ab"}"#.to_string(),
            format!(r#"{{"a":"{}"}}"#, "ab".repeat(32)),
            format!(r#"{{"a":"sha256:{}"}}"#, "AB".repeat(32)),
        ] {
            assert!(
                parse(Some("broker"), Some("https://broker.test"), Some(&bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn storage_accounts_need_all_four_settings() {
        const PAYOUTS: &str = "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b";
        let all = [
            ("ATTESTOR_ACCOUNT_URL", "https://account.test/"),
            ("ATTESTOR_ACCOUNT_SIGNIN_DOMAIN", " console.account.test "),
            ("ATTESTOR_STORAGE_V2_RELAYER", "https://storage.test"),
            ("ATTESTOR_STORAGE_V2_PAYOUTS", PAYOUTS),
        ];
        let parse = |settings: &[(&str, &str)]| {
            StorageAccounts::parse(|key| {
                settings
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_string())
            })
        };
        let with = |key: &'static str, value: &'static str| {
            let mut settings = all.to_vec();
            settings.retain(|(k, _)| *k != key);
            settings.push((key, value));
            parse(&settings)
        };

        assert_eq!(parse(&[]).unwrap(), None);
        assert_eq!(parse(&all.map(|(k, _)| (k, " "))).unwrap(), None);
        for left_out in 0..all.len() {
            let mut some = all.to_vec();
            some.remove(left_out);
            assert!(parse(&some).is_err(), "without {}", all[left_out].0);
        }
        let got = parse(&all).unwrap().unwrap();
        assert_eq!(got.account_url, "https://account.test");
        assert_eq!(got.signin_domain, "console.account.test");
        assert_eq!(got.relayer, "https://storage.test");
        assert_eq!(got.payouts, PAYOUTS.parse::<Address>().unwrap());
        assert_eq!(got.card_micros, 1_000_000);
        let got = with("ATTESTOR_STORAGE_CARD_MICROS", "250000").unwrap();
        assert_eq!(got.unwrap().card_micros, 250_000);

        for here in ["http://127.0.0.1:18710", "http://localhost:18710", "http://[::1]:18710"] {
            let got = with("ATTESTOR_ACCOUNT_URL", here).unwrap().unwrap();
            assert_eq!(got.account_url, here);
            let got = with("ATTESTOR_STORAGE_V2_RELAYER", here).unwrap().unwrap();
            assert_eq!(got.relayer, here);
        }

        for (key, bad) in [
            ("ATTESTOR_ACCOUNT_URL", "http://account.test"),
            ("ATTESTOR_ACCOUNT_URL", "http://127.0.0.1.account.test"),
            ("ATTESTOR_ACCOUNT_URL", "http://127.0.0.1@account.test"),
            ("ATTESTOR_ACCOUNT_URL", "http://10.0.0.1"),
            ("ATTESTOR_ACCOUNT_URL", "ftp://127.0.0.1"),
            ("ATTESTOR_STORAGE_V2_RELAYER", "http://localhost.storage.test"),
            ("ATTESTOR_ACCOUNT_URL", "https://account.test/?a=1"),
            ("ATTESTOR_ACCOUNT_SIGNIN_DOMAIN", "https://console.account.test"),
            ("ATTESTOR_STORAGE_V2_RELAYER", "storage.test"),
            ("ATTESTOR_STORAGE_V2_PAYOUTS", "0x12"),
            ("ATTESTOR_STORAGE_CARD_MICROS", "0"),
            ("ATTESTOR_STORAGE_CARD_MICROS", "1.5"),
        ] {
            assert!(with(key, bad).is_err(), "{key}={bad}");
        }
    }

    #[test]
    fn capabilities_follow_the_release_and_configured_framework_images() {
        let frameworks = parse_frameworks(Some("0g-harness:harness-new".into())).unwrap();
        let caps = runtime_capabilities("default-new", &frameworks);
        assert_eq!(caps.len(), 2);
        for capability in &caps {
            assert_eq!(capability.secret_env_versions, vec![1, 2, 3]);
            assert!(capability.providers.contains(&"openai".to_string()));
            assert_eq!(capability.formats, vec!["openai", "anthropic"]);
        }
    }

    #[test]
    fn capabilities_do_not_advertise_unknown_images_or_protocols() {
        let frameworks =
            parse_frameworks(Some("future:unknown-image,0g-harness:shared".into())).unwrap();
        let caps = runtime_capabilities("default", &frameworks);
        assert!(!caps.iter().any(|cap| cap.image == "unknown-image"));
        assert_eq!(
            caps.iter()
                .find(|cap| cap.image == "shared")
                .unwrap()
                .formats,
            vec!["openai", "anthropic"]
        );
    }

    #[test]
    fn secret_env_flag_is_opt_in() {
        for on in ["true", "1", "on", "yes", " TRUE "] {
            assert!(parse_opt_in(Some(on)), "{on:?} must enable");
        }
        for off in ["", "false", "0", "off", "no", "ture", "enabled"] {
            assert!(!parse_opt_in(Some(off)), "{off:?} must not enable");
        }
        assert!(!parse_opt_in(None), "unset must not enable");
    }

    #[test]
    fn opt_addr_blank_is_none_and_typo_is_an_error() {
        const K: &str = "ATTESTOR_VERIFIED_FEEDBACK_ADDR";
        // .env.example ships it blank → unset, not an error. The zero address
        // names no registry: also unset (the worker warns, /config serves null).
        for blank in [
            None,
            Some(""),
            Some("   "),
            Some("0x0000000000000000000000000000000000000000"),
            Some(" 0x0000000000000000000000000000000000000000 "),
        ] {
            assert_eq!(parse_opt_addr(K, blank).unwrap(), None, "{blank:?}");
        }
        let a = parse_opt_addr(K, Some(" 0x00000000000000000000000000000000000000B7 "))
            .unwrap()
            .expect("valid address");
        assert_eq!(
            format!("{a:#x}"),
            "0x00000000000000000000000000000000000000b7"
        );
        // A typo must fail startup, not silently disable ServeProofs.
        for bad in [
            "0x1234",
            "not-an-address",
            "0x00000000000000000000000000000000000000ZZ",
        ] {
            let err = parse_opt_addr(K, Some(bad)).unwrap_err().to_string();
            assert!(err.contains(K), "error must name the var: {err}");
        }
    }

    #[test]
    fn parse_frameworks_name_and_image() {
        let fws = parse_frameworks(Some(" 0g-harness:0g-sealed-harness ".to_string())).unwrap();
        assert_eq!(fws.len(), 1);
        assert_eq!(fws[0].name, "0g-harness");
        assert_eq!(fws[0].image.as_deref(), Some("0g-sealed-harness"));
        let fws = parse_frameworks(Some("0g-harness".to_string())).unwrap();
        assert_eq!(fws[0].image, None); // no image → default snapshot
    }

    #[test]
    fn parse_frameworks_refuses_the_old_harness_name() {
        let err = parse_frameworks(Some("dsh:0g-sealed-dsh".into())).unwrap_err();
        assert!(err.to_string().contains("0g-harness"), "{err}");
    }

    // LEGACY(framework-migration)
    #[test]
    fn parse_frameworks_refuses_a_retired_framework() {
        for raw in [
            "openclaw",
            "0g-harness:h,hermes:0g-sealed-hermes",
            "prime-agent:p",
        ] {
            let err = parse_frameworks(Some(raw.into())).unwrap_err().to_string();
            assert!(
                err.contains("retired") && err.contains("0g-harness"),
                "{raw}: {err}"
            );
        }
    }

    #[test]
    fn parse_frameworks_empty_or_none_defaults_0g_harness() {
        for raw in [None, Some(String::new()), Some("  ,  ".to_string())] {
            let fws = parse_frameworks(raw).unwrap();
            assert_eq!(fws.len(), 1);
            assert_eq!(fws[0].name, "0g-harness");
            assert_eq!(fws[0].image, None);
        }
    }
}
