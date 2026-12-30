//! Domain types shared across api / worker / indexer.

use alloy::primitives::{Address, Bytes, TxHash, B256, U256};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// ── Core IDs ────────────────────────────────────────────────────────────
pub type SealId = B256;
pub type DataHash = B256;
pub type ImageHash = B256;
pub type AgentId = U256;
pub type JobId = uuid::Uuid;

// ── iData (opaque payload pipeline) ─────────────────────────────────────
//
// User submits `IDataInput`. Attestor transforms each into `IDataArtifact`:
//   plaintext   --serialize--> bytes
//   bytes       --AES-GCM(dataKey)--> ciphertext
//   ciphertext  --upload 0G--> StorageRoot
//   merkle root (== dataHash, computed locally) → chain
//   ECIES(dataKey, agentSeal_pub) = sealedKey
//   description = JSON({ role, extra..., storage_ptr })
// On-chain `IntelligentData` = { description, data_hash } per entry.

#[derive(Clone, Serialize, Deserialize)]
pub struct IDataInput {
    /// Free-form role tag ("config" | "memory" | "model" | ...).
    /// Attestor does not enforce a vocabulary.
    pub role: String,
    /// Opaque JSON plaintext. Attestor serializes + encrypts verbatim.
    pub plaintext: serde_json::Value,
    /// Extra fields merged into the on-chain description JSON (besides the
    /// storage pointer which the attestor injects).
    #[serde(default)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IDataArtifact {
    pub role: String,
    pub description: String, // on-chain description JSON (rendered)
    pub storage_root: StorageRoot,
    pub sealed_key: Bytes, // ECIES ciphertext
    pub data_hash: DataHash,
    /// Encrypted iData bytes — populated at deploy time so a failed
    /// storage upload can be retried with byte-identical content (same
    /// dataHash matches what's already on chain). Cleared once storage
    /// transitions to Confirmed; an empty Bytes means "already on 0g
    /// storage, retrieve from `storage_root`".
    #[serde(default, skip_serializing_if = "bytes_is_empty")]
    pub ciphertext: Bytes,
}

/// Public chain metadata cannot carry the deployer's persisted retry bytes.
/// Synchronization merges those bytes only from the currently locked DB row.
#[derive(Debug, Clone)]
pub struct ChainIDataArtifact {
    pub role: String,
    pub description: String,
    pub storage_root: StorageRoot,
    pub sealed_key: Bytes,
    pub data_hash: DataHash,
}

pub(crate) fn merge_chain_i_data(
    storage_stage: &StageStatus,
    current: &[IDataArtifact],
    incoming: Vec<ChainIDataArtifact>,
) -> Option<Vec<IDataArtifact>> {
    // A confirmed empty array is the phase-2 scratch cleanup. Chain events
    // must not refill it, including events fetched before that cleanup.
    if matches!(storage_stage, StageStatus::Confirmed { .. }) && current.is_empty() {
        return None;
    }
    Some(
        incoming
            .into_iter()
            .map(|metadata| {
                let ciphertext = current
                    .iter()
                    .find(|stored| {
                        stored.data_hash == metadata.data_hash
                            && stored.description == metadata.description
                    })
                    .map(|stored| stored.ciphertext.clone())
                    .unwrap_or_default();
                IDataArtifact {
                    role: metadata.role,
                    description: metadata.description,
                    storage_root: metadata.storage_root,
                    sealed_key: metadata.sealed_key,
                    data_hash: metadata.data_hash,
                    ciphertext,
                }
            })
            .collect(),
    )
}

fn bytes_is_empty(b: &Bytes) -> bool {
    b.is_empty()
}

// ── Storage pointer embedded in description JSON ───────────────────────
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageRoot {
    pub root_hash: B256,
    pub indexer: String,
    pub size: u64,
}

// ── Sandbox envelope (user-signed, attestor relays verbatim) ───────────
//
// Three HTTP headers carrying a user-signed envelope that the attestor
// relays unmodified to `POST {sandbox}/api/sandbox` (and peer endpoints).
// Signature is EIP-191 personal_sign over the canonical JSON:
//   {"action":"<action>","expires_at":<unix>,"nonce":"<32hex>",
//    "payload":<action-body>,"resource_id":"<sandbox-id-or-empty>"}
//
// The attestor never re-signs — sandbox's own auth middleware verifies.
// See `reference_sandbox_api.md` for the spec.
#[derive(Clone, Serialize, Deserialize)]
pub struct SandboxEnvelope {
    /// Signer's EOA — must equal the `/deploy` request's `owner` field.
    pub wallet_address: Address,
    /// base64(canonical JSON bytes that were signed). Opaque relay.
    pub signed_message_b64: String,
    /// 65-byte secp256k1 signature; V ∈ {27, 28}.
    pub wallet_signature: Bytes,
}

/// Debug for logs: job payloads carry iData plaintext and signed messages
/// whose env may hold an API key, so neither is ever printed.
struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::fmt::Debug for IDataInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IDataInput")
            .field("role", &self.role)
            .field("plaintext", &Redacted)
            .field("extra", &self.extra)
            .finish()
    }
}

impl std::fmt::Debug for SandboxEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxEnvelope")
            .field("wallet_address", &self.wallet_address)
            .field("signed_message_b64", &Redacted)
            .field("wallet_signature", &self.wallet_signature)
            .finish()
    }
}

impl SandboxEnvelope {
    /// `expires_at` of the signed canonical message (unix seconds).
    pub fn expires_at(&self) -> anyhow::Result<i64> {
        use base64::Engine as _;
        #[derive(Deserialize)]
        struct Signed {
            expires_at: i64,
        }
        let bytes =
            base64::engine::general_purpose::STANDARD.decode(self.signed_message_b64.as_bytes())?;
        Ok(
            crate::sandbox::parse_signed_object::<Signed>(&bytes)?
                .expires_at,
        )
    }
}

// ── /deploy ─────────────────────────────────────────────────────────────
//
// User-facing input shape. Public display fields (`name`/`description`/
// `image`) live at the top level — they feed both the ERC-8004 metadata
// entries and the off-chain AgentCard JSON (which the attestor uploads to
// OSS and writes into ERC-721 `tokenURI`). Private runtime data lives in
// `i_data`, which the owner supplies whole (the SDK's default is the
// `persona` seed alone), so there's always ≥1 IntelligentData on chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRequest {
    pub idempotency_key: String,
    pub owner: Address,
    /// EIP-191 `personal_sign` signature (65 bytes, V ∈ {27,28}) over
    /// the exact bytes encoded in `owner_signed_message_b64`. See
    /// `auth::deploy::CanonicalDeploy` for the payload shape.
    pub owner_signature: Bytes,
    /// Base64 of the canonical JSON bytes the owner signed. The attestor
    /// recovers the signer from this + `owner_signature`, asserts equality
    /// with `owner`, and cross-checks every other field below against
    /// the decoded payload — so a stolen signature can't be replayed on
    /// a mutated request.
    pub owner_signed_message_b64: String,

    /// Public display name. Required, non-empty.
    pub name: String,
    /// Public description. Required, non-empty.
    pub description: String,
    /// Public avatar — either an external URL or a `data:` URL. Optional;
    /// when absent the attestor falls back to a deterministic pixel-art
    /// avatar derived from `seal_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,

    /// The agent's complete iData, exactly as it will be encrypted and
    /// minted (WYSIWYS: what the owner signs is what gets sealed — the
    /// attestor synthesizes NOTHING). Every role is opaque to the attestor
    /// except a `role="framework"` entry, which, when present, must name
    /// the framework the deploy runs on (`i_data_validate::deploy_framework`,
    /// LEGACY(framework-migration)). The SDK's `defaultIData()` builds the
    /// `persona` seed from a name and description.
    #[serde(default)]
    pub i_data: Vec<IDataInput>,

    /// User-signed envelope authorizing sandbox `create`. Relayed as-is by the
    /// worker when it calls `POST {sandbox}/api/sandbox`. Optional: omit it to
    /// MINT WITHOUT provisioning a container — the agent lands Offline (minted,
    /// no runtime) and is brought online later via `/start`. The "mint-only"
    /// deploy (SDK `provision: false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_envelope: Option<SandboxEnvelope>,

    /// The owner stores the agent's credential set right after this deploy
    /// is accepted (the SDK puts the model key there), so its container is
    /// created once the set is stored, or after `AWAIT_CREDENTIALS` in the
    /// worker: a container that boots first gets no set until its next
    /// boot. Signed with the rest (`CanonicalDeploy`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub await_credentials: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub await_storage_card: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AwaitedFromOwner {
    pub credentials_until: Option<DateTime<Utc>>,
    pub storage_card_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployResponse {
    pub seal_id: SealId,
    pub agent_seal_addr: Address,
    pub subscribe_url: String,
}

/// `POST /clone` — dual-mode (issue #133):
///
/// - **owner mode** (original): the SOURCE agent's owner signs a
///   `auth::clone::CanonicalClone` payload; the attestor verifies the signer
///   equals the live on-chain `ownerOf(source_agent_id)`. Wire shape
///   unchanged.
/// - **contract mode**: the BUYER (`target_owner`) signs a
///   `auth::clone::CanonicalCloneContract` intent and the on-chain
///   `ICloneAuthorizer` configured by the source owner decides. Marketplace
///   fork flow: publisher opts in once via `setCloneAuthorizer`, buyers fork.
///
/// Exactly one mode's credentials may be present; the route enforces it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneRequest {
    pub idempotency_key: String,
    /// The already-minted source agent to clone from.
    pub source_agent_id: AgentId,
    /// Who the clone is minted to.
    pub target_owner: Address,
    /// Owner mode: EIP-191 signature by the source owner over
    /// `CanonicalClone`. Required iff `authorization` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signature: Option<Bytes>,
    /// Owner mode: base64 of the exact canonical bytes signed above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signed_message_b64: Option<String>,
    /// Contract mode credentials. Required for policy-mode cloning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<CloneAuthorization>,
}

/// Contract-mode (`authorization`) credentials for `POST /clone` (issue #133).
///
/// The buyer signs intent over the SAME binding fields as owner mode but
/// under a DISTINCT domain (`AgenticID.CloneContract.v1`), so a signature
/// minted for one mode can never be replayed as the other. The authorizer
/// address is deliberately NOT client-supplied: the attestor reads the live
/// on-chain `cloneAuthorizerOf(source)` and pre-checks `canClone` — the
/// authoritative gate is the atomic consult inside the `cloneFrom` mint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CloneAuthorization {
    Contract {
        /// EIP-191 signature by `target_owner` over `CanonicalCloneContract`.
        intent_signature: Bytes,
        /// base64 of the exact canonical bytes signed above.
        intent_signed_message_b64: String,
        /// Opaque bytes forwarded to the source's `ICloneAuthorizer.canClone`
        /// (e.g. abi-encoded purchase id / listing terms — the market's shape).
        auth_data: Bytes,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneResponse {
    /// The NEW clone's seal_id (not the source's).
    pub seal_id: SealId,
    pub agent_seal_addr: Address,
    pub subscribe_url: String,
}

// ── Stage state machine (per track) ─────────────────────────────────────
//
// Three parallel tracks: storage / mint / container. Each is its own
// independent state machine:
//   NotStarted → Submitted → Confirmed
//                          ↘ Failed
//   (container may additionally transition Confirmed → Stopped)

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StageStatus {
    NotStarted,
    Submitted {
        tx_hash: Option<TxHash>,
        at: DateTime<Utc>,
    },
    Confirmed {
        at: DateTime<Utc>,
    },
    Stopped {
        at: DateTime<Utc>,
        reason: String,
    },
    Failed {
        at: DateTime<Utc>,
        reason: String,
    },
}

impl StageStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Confirmed { .. } | Self::Stopped { .. } | Self::Failed { .. }
        )
    }

    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }

    /// The serialized `state` tag, i.e. what `container_stage->>'state'`
    /// holds in the database.
    pub fn state_tag(&self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Submitted { .. } => "submitted",
            Self::Confirmed { .. } => "confirmed",
            Self::Stopped { .. } => "stopped",
            Self::Failed { .. } => "failed",
        }
    }
}

// ── Deployment phase (derived) ──────────────────────────────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentPhase {
    // Deploy in flight: storage / mint / container provisioning, nothing
    // failed, container not yet running. (Collapses the old Pending +
    // Provisioning + booting-Ready — granular per-track progress is shown
    // separately via the storage/mint/container stages, not the phase.)
    Deploying,
    // Container Confirmed — the agent is serving.
    Running,
    // Container Stopped — owner-initiated pause; the sandbox is preserved and
    // resumable via `start`. (The sweeps write Offline, not Stopped, when the
    // sandbox is actually gone, so Stopped strictly means "user stopped it".)
    Stopped,
    // Minted + data uploaded, but no running container — the container failed,
    // timed out, crashed, or was torn down on ownership transfer. The agent
    // exists on chain; the (new) owner brings it online via a fresh create.
    // The cause is carried in `container_stage`'s Failed/Stopped `reason`, which
    // the UI maps to the right message + bring-online sub-routing.
    Offline,
    // Deploy never completed: storage or mint Failed. Recover via retry.
    // (Container-level failure is Offline, not Failed — the agent is minted.)
    Failed,
}

pub fn derive_phase(
    storage: &StageStatus,
    mint: &StageStatus,
    container: &StageStatus,
) -> DeploymentPhase {
    // Deploy never completed: a storage/mint failure dominates → Failed
    // (retry). A *container* failure is NOT Failed — the agent is already
    // minted, so it falls through to Offline below.
    if storage.is_failed() || mint.is_failed() {
        return DeploymentPhase::Failed;
    }
    if matches!(container, StageStatus::Confirmed { .. }) {
        return DeploymentPhase::Running;
    }
    if matches!(container, StageStatus::Stopped { .. }) {
        return DeploymentPhase::Stopped;
    }
    // Minted + data uploaded (storage + mint both Confirmed): the agent exists
    // on chain. If the container failed or was reset/torn-down (NotStarted) it
    // needs to be brought online → Offline; if it's still coming up
    // (Submitted) it's Deploying.
    if matches!(storage, StageStatus::Confirmed { .. })
        && matches!(mint, StageStatus::Confirmed { .. })
    {
        return match container {
            StageStatus::Failed { .. } | StageStatus::NotStarted => DeploymentPhase::Offline,
            _ => DeploymentPhase::Deploying,
        };
    }
    // storage / mint still in flight (nothing failed yet) → Deploying.
    DeploymentPhase::Deploying
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentityEvidence {
    pub has_agent_id: bool,
    pub has_reported: bool,
}

pub fn proven_identity(
    storage: StageStatus,
    mint: StageStatus,
    container: &StageStatus,
    evidence: IdentityEvidence,
    now: chrono::DateTime<chrono::Utc>,
) -> (StageStatus, StageStatus) {
    let confirmed = |stage: &StageStatus| matches!(stage, StageStatus::Confirmed { .. });
    let runs = confirmed(container);
    let storage = if runs && !confirmed(&storage) {
        StageStatus::Confirmed { at: now }
    } else {
        storage
    };
    let mint = match mint {
        StageStatus::Confirmed { .. } => mint,
        _ if evidence.has_agent_id => StageStatus::Confirmed { at: now },
        StageStatus::NotStarted if runs || evidence.has_reported => StageStatus::Submitted {
            tx_hash: None,
            at: now,
        },
        StageStatus::Failed { .. } if runs => StageStatus::Submitted {
            tx_hash: None,
            at: now,
        },
        _ => mint,
    };
    (storage, mint)
}

/// The sandbox provider instance that signed a container certificate: its
/// TappRegistry scope and the recovered provider signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInstance {
    pub chain_id: u64,
    pub registry_address: Address,
    pub app_id: String,
    pub registered_at: u64,
    pub signer: Address,
}

/// The container conclusion `/provision` records from a verified v3
/// certificate. The seven columns are written and cleared together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerRecord {
    /// 33-byte compressed secp256k1 container key (`SANDBOX_SEAL_KEY`).
    pub pubkey: Bytes,
    pub image_hash: ImageHash,
    pub provider: ProviderInstance,
}

/// A container's last `POST /status` report, as kept on its deployment row
/// (`Deployment::container_status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerStatus {
    /// `starting`, `running`, `warning`, `error` or `stopping`.
    pub level: ContainerReportStatus,
    /// The container's reason, for a `warning`, `error` or `stopping`
    /// report that gave one. It carries no secret values (sealed's status
    /// messages never do).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the attestor accepted the report.
    pub at: DateTime<Utc>,
}

// ── Deployment aggregate (persisted) ────────────────────────────────────
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Deployment {
    pub seal_id: SealId,
    pub agent_seal_addr: Address,
    pub owner: Address,
    pub agent_id: Option<AgentId>,

    /// Canonical OSS URL of the AgentCard JSON. Empty until the worker
    /// finishes the upload + `setAgentURI` second-phase write.
    pub agent_uri: String,

    /// The fully-derived AgentCard JSON — ERC-721 + ERC-8004 shape. The
    /// worker assembles this after mint (so `registrations[].agentId` is
    /// known) and uploads the bytes verbatim to OSS; `agent_uri` points at
    /// those exact bytes. DB is the single source of truth — if OSS PUT
    /// fails the worker can retry from this blob. Empty object until the
    /// worker build stage runs.
    pub agent_card: serde_json::Value,

    /// Internal retry material (sealed keys, and ciphertext until storage
    /// confirms). Never serialized outward: no client reads it, and
    /// `GET /deployment/:seal_id` is unauthenticated.
    #[serde(default, skip_serializing)]
    pub i_data: Vec<IDataArtifact>,

    /// Set on CLONE rows at accept (issue #147): the static recipe /retry
    /// needs to re-drive `handle_clone` under the same identity. Clones
    /// deliberately persist NO re-seal output (a stored snapshot rots the
    /// moment the source evolves — the #27 lesson); the perishable material
    /// is recomputed from live chain state on every run, and this field
    /// carries only the immutable intent. None on deploy rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_params: Option<CloneRetryParams>,
    /// Framework name from the deploy-time iData binding. None on legacy rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,

    pub phase: DeploymentPhase,
    pub storage_stage: StageStatus,
    pub mint_stage: StageStatus,
    pub container_stage: StageStatus,

    /// 0g-sandbox's resource id (UUID) returned by `POST /api/sandbox`.
    /// Required on the envelope for `/restart` and `/stop` (where it maps to
    /// the canonical `resource_id` field). None until container track succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,

    /// Timestamp of the first successful `POST /provision` call for this
    /// deployment. Non-None means the container passed sandbox-attestation
    /// checks and received its encrypted `agentSeal_priv`. Observers use
    /// this to distinguish "container spawned but never auth'd" from
    /// "container auth'd but hasn't reported running yet".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioned_at: Option<DateTime<Utc>>,

    /// What the first accepted `/provision` of the current container
    /// established from its v3 certificate: the container key, its image and
    /// the provider instance that signed it. Later boots of that container
    /// send no certificate and are checked against this record. Cleared with
    /// every new boot ticket, reset and ownership revocation. Never
    /// serialized: `GET /deployment/:seal_id` is unauthenticated.
    #[serde(skip)]
    pub container_record: Option<ContainerRecord>,

    /// Wall-clock deadline for the container to complete `/provision`.
    /// Written by `handle_deploy` / `handle_sandbox_recreate` once
    /// `sandbox.create` succeeds. Worker sweep flips
    /// `container_stage` to Failed if `now > deadline` AND stage is
    /// still Submitted — so "/provision never came" becomes a
    /// first-class observable state instead of an indistinguishable
    /// stuck Submitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provision_deadline: Option<DateTime<Utc>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provision_timeout_reason: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_seen_at: Option<DateTime<Utc>>,

    /// Last `/provision` validation error (image_hash rejected, signer
    /// mismatch, stale attestation, etc.) — surfaces in the UI so
    /// "still booting" is distinguishable from "broken". Cleared by the
    /// next accepted `/provision` and when a new container is issued a
    /// boot ticket. None means no rejection since then (or pre-feature
    /// row).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_provision_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_provision_error_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_provision_refusal: Option<String>,

    /// The last status the container reported on `POST /status`, for the
    /// boot it describes. `phase` folds `warning` into `running` (the agent
    /// is up), so this is where a running agent that cannot do its work
    /// (for example, its settings give it no model) shows. Cleared when a
    /// boot is authorized or accepted, so it never describes an earlier
    /// container. None until the current boot reports (or pre-feature row).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_status: Option<ContainerStatus>,

    /// The owner's configuration document — OPAQUE. attestor stores it as
    /// received, serves it to the container over `/provision`, and never
    /// parses, validates or logs its contents; the vocabulary lives in the
    /// sealed container (`sealed/internal/settings`). None = never
    /// configured.
    ///
    /// Never serialized outward with the rest of the row: it is the owner's
    /// document, and `GET /deployment/:seal_id` is unauthenticated. The one
    /// way to read it is `GET /settings`, which proves the caller is the
    /// live on-chain owner.
    #[serde(default, skip_serializing)]
    pub settings: Option<serde_json::Value>,

    /// The last document a container booted on successfully (promoted from
    /// `settings` when a `running` report arrives for a version no boot had
    /// confirmed). Internal recovery material, not part of what clients
    /// edit — never serialized outward.
    #[serde(default, skip_serializing)]
    pub settings_last_good: Option<serde_json::Value>,

    /// Number of accepted settings writes, and the CAS token an owner write
    /// must match (`base_version` in the signed message). Echoed to the
    /// owner by `POST /settings` and `GET /settings`; 0 = never configured.
    #[serde(default)]
    pub settings_version: i64,

    /// The version `settings_last_good` holds. Promotion happens only while
    /// this is behind `settings_version`, which is what keeps a repeated
    /// heartbeat from promoting a document no boot exercised.
    #[serde(default, skip_serializing)]
    pub settings_confirmed_version: i64,

    /// How many boots have been served the current unconfirmed document.
    /// Past the first, `/provision` serves `settings_last_good` instead.
    #[serde(default, skip_serializing)]
    pub settings_attempts: i32,

    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Deployment {
    /// True when only a new sandbox brings the agent up: resuming the deploy
    /// (`/retry`) then creates one, and otherwise buys nothing.
    pub fn needs_fresh_sandbox(&self) -> bool {
        match self.container_stage {
            StageStatus::Failed { .. } | StageStatus::Stopped { .. } => true,
            StageStatus::NotStarted | StageStatus::Submitted { .. } => self.sandbox_id.is_none(),
            StageStatus::Confirmed { .. } => false,
        }
    }

    pub fn is_an_unfinished_clone(&self) -> bool {
        self.clone_params.is_some()
            && (self.agent_uri.is_empty()
                || !matches!(self.mint_stage, StageStatus::Confirmed { .. }))
    }

    /// True once the current container has completed `/provision`: the
    /// timestamp and its container record (key, image, provider instance)
    /// are written.
    pub fn is_provisioned(&self) -> bool {
        self.provisioned_at.is_some() && self.container_record.is_some()
    }

    /// True when the owner's current document has spent its boot and every
    /// boot from here is served `settings_last_good` instead.
    ///
    /// Stable on purpose — flapping between a document that boots and one
    /// that does not would be worse than staying on the one that works — and
    /// therefore terminal until the owner pushes again: `/provision` serves
    /// the current document only on its first attempt, and promotion refuses
    /// an attempt past the first because that boot exercised the FALLBACK,
    /// not the current document. A write resets the counter, so re-pushing
    /// IS the retry.
    ///
    /// Read by `GET /settings` so that state is visible to the owner, whose
    /// agent is otherwise silently running a configuration they did not
    /// choose.
    pub fn settings_fallback_active(&self) -> bool {
        self.settings_version > self.settings_confirmed_version
            && settings_fallback_serves(self.settings_attempts, self.settings_last_good.is_some())
    }
}

/// Identity of the process claiming the owner's unconfirmed settings. A
/// layered process may first read them only to hand off to the selected sealed.
#[derive(Clone, Copy, Debug)]
pub struct SettingsBoot {
    pub(crate) id: B256,
    pub(crate) sealed: Option<B256>,
    pub(crate) handover_to: Option<B256>,
}

impl SettingsBoot {
    pub fn new(id: B256, sealed: Option<B256>, pin: Option<B256>) -> Self {
        Self {
            id,
            sealed,
            handover_to: sealed.and_then(|running| pin.filter(|target| *target != running)),
        }
    }
}

/// Does the boot counted as attempt number `attempts` get
/// `settings_last_good` rather than the owner's current document?
///
/// The one rule `/provision` decides with (on the attempt it just counted)
/// and `GET /settings` reports on (on the count stored in the row), so what
/// the owner is told and what the container is handed cannot drift.
pub fn settings_fallback_serves(attempts: i32, has_last_good: bool) -> bool {
    attempts > 1 && has_last_good
}

// ── Sandbox create response ─────────────────────────────────────────────
//
// Response body from `POST {sandbox}/api/sandbox`. Sandbox actually returns
// many more fields (cpu/memory/labels/env/…) but we only persist what the
// attestor needs for later lifecycle calls. `#[serde(default)]` +
// non-strict field set keep us resilient to sandbox adding/removing fields.
#[derive(Debug, Clone, Deserialize)]
pub struct SandboxCreateResponse {
    pub id: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default, rename = "createdAt")]
    pub created_at: Option<String>,
    /// The container key from the certificate the provider wrote into the
    /// new sandbox's env (`env.SANDBOX_SEAL_ATTESTATION`, which the provider
    /// returns with the sandbox), for this seal. Filled by the client after
    /// parsing; None when the response carried no such certificate.
    #[serde(skip)]
    pub container_pubkey: Option<Vec<u8>>,
}

// Shape returned by `SandboxClient::get_sandbox`. Mirrors the relevant
// subset of 0g-sandbox's `daytona.Sandbox` JSON — only fields attestor
// reads today are surfaced; non-strict field set keeps us resilient.
//
// `state` values observed on the wire: "started", "starting", "stopped",
// "stopping", "archived", "archiving", "error" (provider-defined; the set
// may grow). `/probe` and the staleness sweep classify by CATEGORY, not by
// enumerating exact values: started/starting = up; "error" = broken (Failed);
// 404 = gone (Failed); everything else = preserved-but-not-running (Stopped,
// resumable). Defaulting unknowns to Stopped avoids wrongly Failing/reaping a
// live sandbox when a new transitional state (e.g. "archiving") appears.
//
// `desired_state` is the provider's target state ("started", "stopped",
// "archived", …). An accepted start of an archived sandbox keeps reporting
// `state` "archived", then "restoring", while `desired_state` is "started".
#[derive(Debug, Clone, Deserialize)]
pub struct SandboxInfo {
    pub id: String,
    pub state: String,
    #[serde(default, rename = "desiredState")]
    pub desired_state: Option<String>,
    /// Why the broker stopped the sandbox, in its own word (`no_funds`,
    /// `stop_asked`, …). The deposit provider never names one.
    #[serde(default)]
    pub stop_reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, B256, U256};

    #[test]
    fn the_deposit_providers_answer_names_no_stop_reason() {
        let deposit: SandboxInfo = serde_json::from_str(
            r#"{"id":"sb-1","state":"stopped","desiredState":"stopped"}"#,
        )
        .unwrap();
        assert_eq!(deposit.stop_reason, None);
    }

    fn envelope(secret: &str) -> SandboxEnvelope {
        SandboxEnvelope {
            wallet_address: Address::repeat_byte(0x11),
            signed_message_b64: secret.to_string(),
            wallet_signature: Bytes::from(vec![0x1b; 65]),
        }
    }

    #[test]
    fn stage_state_tag_is_the_serialized_tag() {
        let at = chrono::Utc::now();
        for stage in [
            StageStatus::NotStarted,
            StageStatus::Submitted { tx_hash: None, at },
            StageStatus::Confirmed { at },
            StageStatus::Stopped {
                at,
                reason: "r".into(),
            },
            StageStatus::Failed {
                at,
                reason: "r".into(),
            },
        ] {
            assert_eq!(
                serde_json::to_value(&stage).unwrap()["state"],
                stage.state_tag()
            );
        }
    }

    #[test]
    fn debug_hides_idata_plaintext_and_signed_message() {
        let idata = IDataInput {
            role: "persona".into(),
            plaintext: serde_json::json!({"api_key": "sk-plaintext-secret"}),
            extra: Default::default(),
        };
        let out = format!("{idata:?}");
        assert!(
            out.contains("persona") && !out.contains("sk-plaintext-secret"),
            "{out}"
        );

        let env = envelope("c2lnbmVkLW1lc3NhZ2Utc2VjcmV0");
        let out = format!("{env:?}");
        assert!(!out.contains("c2lnbmVkLW1lc3NhZ2Utc2VjcmV0"), "{out}");
        assert!(
            out.contains(&format!("{:?}", Address::repeat_byte(0x11))),
            "{out}"
        );

        let job = JobPayload::Deploy {
            seal_id: B256::repeat_byte(1),
            owner: Address::ZERO,
            i_data: vec![idata],
            name: "n".into(),
            description: "d".into(),
            image: None,
            sandbox_envelope: Some(env),
            await_credentials: false,
            await_storage_card: false,
        };
        let out = format!("{job:?}");
        assert!(
            !out.contains("sk-plaintext-secret") && !out.contains("c2lnbmVkLW1lc3NhZ2Utc2VjcmV0"),
            "{out}"
        );
    }

    #[test]
    fn job_kind_matches_serde_tag_and_seal_id() {
        let seal = B256::repeat_byte(7);
        let jobs = vec![
            JobPayload::Deploy {
                seal_id: seal,
                owner: Address::ZERO,
                i_data: vec![],
                name: String::new(),
                description: String::new(),
                image: None,
                sandbox_envelope: None,
                await_credentials: false,
                await_storage_card: false,
            },
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: envelope("x"),
            delegation: None,
            },
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: envelope("x"),
            delegation: None,
            },
            JobPayload::SandboxRecreate {
                seal_id: seal,
                sandbox_envelope: envelope("x"),
            },
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: vec![],
                sandbox_envelope: None,
            },
            JobPayload::SandboxTeardown {
                seal_id: seal,
                expected_sandbox_id: None,
            },
            JobPayload::Clone {
                new_seal_id: seal,
                source_seal_id: B256::repeat_byte(8),
                target_owner: Address::ZERO,
                name: String::new(),
                description: String::new(),
                image: None,
                authorization: JobCloneAuth::default(),
                owner_signer: None,
            },
        ];
        for job in jobs {
            let tag = serde_json::to_value(&job).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string();
            assert_eq!(job.kind(), tag);
            assert_eq!(job.seal_id(), seal);
        }
    }

    #[test]
    fn job_payload_clone_serde_roundtrip() {
        // PostgresJobQueue serializes JobPayload; a missing/renamed
        // field would only surface at runtime. Lock the Clone shape here.
        let p = JobPayload::Clone {
            new_seal_id: B256::repeat_byte(1),
            source_seal_id: B256::repeat_byte(2),
            target_owner: Address::from([3u8; 20]),
            name: "Sage".into(),
            description: "d".into(),
            image: None,
            authorization: JobCloneAuth::Owner,
            owner_signer: None,
        };
        let json = serde_json::to_string(&p).unwrap();
        let back: JobPayload = serde_json::from_str(&json).unwrap();
        match back {
            JobPayload::Clone {
                new_seal_id,
                source_seal_id,
                target_owner,
                name,
                authorization,
                ..
            } => {
                assert_eq!(new_seal_id, B256::repeat_byte(1));
                assert_eq!(source_seal_id, B256::repeat_byte(2));
                assert_eq!(target_owner, Address::from([3u8; 20]));
                assert_eq!(name, "Sage");
                assert_eq!(authorization, JobCloneAuth::Owner);
            }
            other => panic!("expected Clone, got {other:?}"),
        }
    }

    #[test]
    fn an_owner_clone_with_its_signer_is_read_by_an_attestor_from_before_the_merge() {
        // The shape an attestor from before the clone merge parses: owner and
        // contract modes only, no owner_signer.
        #[allow(dead_code)]
        #[derive(Deserialize)]
        enum OldAuth {
            Owner,
            Contract {
                authorizer: Address,
                auth_data: Bytes,
                caller: Address,
            },
        }
        #[allow(dead_code)]
        #[derive(Deserialize)]
        struct OldRecipe {
            source_seal_id: SealId,
            name: String,
            description: String,
            #[serde(default)]
            image: Option<String>,
            #[serde(default = "old_owner")]
            authorization: OldAuth,
        }
        fn old_owner() -> OldAuth {
            OldAuth::Owner
        }
        let signer = Address::from([7u8; 20]);
        let recipe = CloneRetryParams {
            source_seal_id: B256::repeat_byte(2),
            name: "Sage".into(),
            description: "d".into(),
            image: None,
            authorization: JobCloneAuth::Owner,
            owner_signer: Some(signer),
        };
        let json = serde_json::to_value(&recipe).unwrap();
        assert!(!json.to_string().contains("OwnerSigned"));
        let old: OldRecipe = serde_json::from_value(json.clone()).unwrap();
        assert!(matches!(old.authorization, OldAuth::Owner));
        let back: CloneRetryParams = serde_json::from_value(json).unwrap();
        assert_eq!(
            back.authorization.with_owner_signer(back.owner_signer),
            JobCloneAuth::OwnerSigned { signer }
        );
        assert_eq!(
            JobCloneAuth::Owner.with_owner_signer(None),
            JobCloneAuth::Owner,
            "no signer recorded: legacy owner mode"
        );
    }

    #[test]
    fn clone_auth_owner_signed_roundtrips_and_legacy_owner_still_parses() {
        let signed = JobCloneAuth::OwnerSigned {
            signer: Address::from([7u8; 20]),
        };
        let json = serde_json::to_string(&signed).unwrap();
        assert_eq!(serde_json::from_str::<JobCloneAuth>(&json).unwrap(), signed);
        // Rows and jobs written before the signer was recorded.
        assert_eq!(
            serde_json::from_str::<JobCloneAuth>(r#""Owner""#).unwrap(),
            JobCloneAuth::Owner
        );
    }

    #[test]
    fn job_payload_clone_serde_legacy_without_authorization_defaults_to_owner() {
        // Jobs serialized by a pre-#133 attestor (no `authorization` field)
        // must keep deserializing as owner-mode clones.
        let new_seal = format!("0x{}", "01".repeat(32));
        let source_seal = format!("0x{}", "02".repeat(32));
        let legacy = format!(
            r#"{{"kind":"clone","new_seal_id":"{new_seal}","source_seal_id":"{source_seal}","target_owner":"0x0303030303030303030303030303030303030303","name":"Sage","description":"d"}}"#
        );
        let back: JobPayload = serde_json::from_str(&legacy).unwrap();
        match back {
            JobPayload::Clone { authorization, .. } => {
                assert_eq!(authorization, JobCloneAuth::Owner);
            }
            other => panic!("expected Clone, got {other:?}"),
        }
    }

    fn signed_envelope(expires_at: i64) -> SandboxEnvelope {
        use base64::Engine as _;
        let signed = format!(
            r#"{{"action":"start","expires_at":{expires_at},"nonce":"00","payload":{{}},"resource_id":"sb"}}"#
        );
        SandboxEnvelope {
            wallet_address: Address::ZERO,
            signed_message_b64: base64::engine::general_purpose::STANDARD.encode(signed),
            wallet_signature: alloy::primitives::Bytes::new(),
        }
    }

    #[test]
    fn only_relay_jobs_expire() {
        let seal = B256::repeat_byte(7);
        let env = signed_envelope(1_800_000_000);
        let jobs = [
            (
                JobPayload::Deploy {
                    seal_id: seal,
                    owner: Address::ZERO,
                    i_data: vec![],
                    name: "n".into(),
                    description: "d".into(),
                    image: None,
                    sandbox_envelope: Some(env.clone()),
                    await_credentials: false,
                    await_storage_card: false,
                },
                None,
            ),
            (
                JobPayload::SandboxStart {
                    seal_id: seal,
                    sandbox_envelope: env.clone(),
                delegation: None,
                },
                Some(1_800_000_000),
            ),
            (
                JobPayload::SandboxStop {
                    seal_id: seal,
                    sandbox_envelope: env.clone(),
                delegation: None,
                },
                Some(1_800_000_000),
            ),
            (
                JobPayload::SandboxRecreate {
                    seal_id: seal,
                    sandbox_envelope: env.clone(),
                },
                Some(1_800_000_000),
            ),
            (
                JobPayload::ResumeDeploy {
                    seal_id: seal,
                    artifacts: vec![],
                    sandbox_envelope: Some(env.clone()),
                },
                None,
            ),
            (
                JobPayload::SandboxTeardown {
                    seal_id: seal,
                    expected_sandbox_id: None,
                },
                None,
            ),
            (
                JobPayload::Clone {
                    new_seal_id: seal,
                    source_seal_id: B256::repeat_byte(8),
                    target_owner: Address::ZERO,
                    name: "n".into(),
                    description: "d".into(),
                    image: None,
                    authorization: JobCloneAuth::Owner,
                    owner_signer: None,
                },
                None,
            ),
        ];
        for (job, expiry) in jobs {
            assert_eq!(job.expires_at().unwrap(), expiry, "{}", job.kind());
        }
        let mut unreadable = signed_envelope(0);
        unreadable.signed_message_b64 = "not base64".into();
        assert!(JobPayload::SandboxStop {
            seal_id: seal,
            sandbox_envelope: unreadable,
        delegation: None,
        }
        .expires_at()
        .is_err());
    }

    #[test]
    fn the_settings_document_never_rides_the_row_serialization() {
        // `GET /deployment/:seal_id` serializes a whole Deployment and is
        // unauthenticated. The owner's document (and the recovery material
        // beside it) must not be in there — `GET /settings` is the only way
        // to read it, and it proves the caller is the live on-chain owner.
        let mut d = empty_deployment();
        d.settings = Some(serde_json::json!({"model": "the-owners-business"}));
        d.settings_last_good = Some(serde_json::json!({"model": "older"}));
        d.settings_version = 3;
        let json = serde_json::to_value(&d).unwrap();
        assert!(json.get("settings").is_none());
        assert!(json.get("settings_last_good").is_none());
        assert!(json.get("settings_confirmed_version").is_none());
        assert!(json.get("settings_attempts").is_none());
    }

    #[test]
    fn provision_binding_material_never_rides_the_row_serialization() {
        // Same reader, same reason: `GET /deployment/:seal_id` is
        // unauthenticated and `/deployments` publishes every seal_id, so
        // anything in the row serialization is readable fleet-wide. The
        // recorded container conclusion and the internal iData retry
        // material must not be in there.
        let mut d = empty_deployment();
        d.container_record = Some(record());
        d.i_data = vec![IDataArtifact {
            role: "framework".into(),
            description: String::new(),
            storage_root: StorageRoot {
                root_hash: B256::ZERO,
                indexer: String::new(),
                size: 0,
            },
            sealed_key: Bytes::from_static(b"sealed"),
            data_hash: B256::ZERO,
            ciphertext: Bytes::from_static(b"ct"),
        }];
        let json = serde_json::to_value(&d).unwrap();
        assert!(json.get("container_record").is_none());
        assert!(json.get("container_pubkey").is_none());
        assert!(json.get("i_data").is_none());
        // What the console reads is still there.
        for k in ["seal_id", "phase", "agent_card"] {
            assert!(json.get(k).is_some(), "{k} missing");
        }
    }

    fn empty_deployment() -> Deployment {
        let now = Utc::now();
        Deployment {
            seal_id: B256::ZERO,
            agent_seal_addr: Address::ZERO,
            owner: Address::ZERO,
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: DeploymentPhase::Deploying,
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        }
    }

    fn dummy_artifact() -> IDataArtifact {
        IDataArtifact {
            role: "config".into(),
            description: "{}".into(),
            storage_root: StorageRoot {
                root_hash: B256::repeat_byte(0xab),
                indexer: "indexer.example".into(),
                size: 42,
            },
            sealed_key: Bytes::from_static(b"sealed"),
            data_hash: B256::repeat_byte(0xcd),
            ciphertext: Bytes::new(),
        }
    }

    fn record() -> ContainerRecord {
        ContainerRecord {
            pubkey: Bytes::from_static(&[2u8; 33]),
            image_hash: B256::repeat_byte(0x11),
            provider: ProviderInstance {
                chain_id: 16602,
                registry_address: Address::repeat_byte(0x22),
                app_id: "sandbox".into(),
                registered_at: 100,
                signer: Address::repeat_byte(0x33),
            },
        }
    }

    // ── Deployment::is_provisioned truth table ─────────────────────────
    //
    // "Provisioned" means the timestamp AND the container record are both
    // set; neither alone is enough.

    #[test]
    fn is_provisioned_requires_timestamp_and_container_record() {
        for (ts, recorded) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut d = empty_deployment();
            d.provisioned_at = ts.then(Utc::now);
            d.container_record = recorded.then(record);
            assert_eq!(
                d.is_provisioned(),
                ts && recorded,
                "(ts={ts}, record={recorded})"
            );
        }
    }

    // ── IDataArtifact serde ────────────────────────────────────────────

    #[test]
    fn idata_artifact_empty_ciphertext_omitted_from_json() {
        let a = dummy_artifact(); // ciphertext = Bytes::new()
        let s = serde_json::to_string(&a).unwrap();
        assert!(
            !s.contains("ciphertext"),
            "empty ciphertext must be skipped: {s}"
        );
    }

    #[test]
    fn idata_artifact_non_empty_ciphertext_serialized() {
        let mut a = dummy_artifact();
        a.ciphertext = Bytes::from_static(b"\x01\x02\x03");
        let s = serde_json::to_string(&a).unwrap();
        assert!(
            s.contains("ciphertext"),
            "non-empty ciphertext must serialize: {s}"
        );
        // alloy::Bytes serializes as 0x-prefixed hex.
        assert!(
            s.contains("0x010203") || s.contains("\"0x010203\""),
            "expected hex-encoded bytes, got: {s}"
        );
    }

    #[test]
    fn idata_artifact_missing_ciphertext_deserializes_to_empty() {
        // Common production case: artifact came from a row where the
        // ciphertext was already cleared (storage Confirmed). The JSON
        // produced by us doesn't carry the field; deserializing it back
        // must yield an empty Bytes — NOT panic, NOT some sentinel.
        let json = r#"{
          "role": "config",
          "description": "{}",
          "storage_root": {
            "root_hash": "0xabababababababababababababababababababababababababababababababab",
            "indexer": "indexer.example",
            "size": 42
          },
          "sealed_key": "0x73656c656e",
          "data_hash": "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
        }"#;
        let a: IDataArtifact = serde_json::from_str(json).unwrap();
        assert!(a.ciphertext.is_empty());
        assert_eq!(a.storage_root.size, 42);
    }

    #[test]
    fn idata_artifact_full_roundtrip_preserves_fields() {
        let mut a = dummy_artifact();
        a.ciphertext = Bytes::from_static(b"\xde\xad\xbe\xef");
        a.role = "memory".into();
        a.storage_root.size = 9999;
        let json = serde_json::to_string(&a).unwrap();
        let b: IDataArtifact = serde_json::from_str(&json).unwrap();
        assert_eq!(a.role, b.role);
        assert_eq!(a.description, b.description);
        assert_eq!(a.storage_root.root_hash, b.storage_root.root_hash);
        assert_eq!(a.storage_root.size, b.storage_root.size);
        assert_eq!(a.storage_root.indexer, b.storage_root.indexer);
        assert_eq!(a.sealed_key, b.sealed_key);
        assert_eq!(a.data_hash, b.data_hash);
        assert_eq!(a.ciphertext, b.ciphertext);
    }

    // ── Stage helpers ──────────────────────────────────────────────────
    // is_terminal / is_failed are tiny, but they're load-bearing in
    // resume logic — get them wrong and a Failed track silently retries
    // on success or vice versa.

    #[test]
    fn stage_status_failed_is_terminal_and_failed() {
        let s = StageStatus::Failed {
            at: Utc::now(),
            reason: "x".into(),
        };
        assert!(s.is_terminal());
        assert!(s.is_failed());
    }

    #[test]
    fn stage_status_confirmed_is_terminal_not_failed() {
        let s = StageStatus::Confirmed { at: Utc::now() };
        assert!(s.is_terminal());
        assert!(!s.is_failed());
    }

    #[test]
    fn stage_status_submitted_not_terminal() {
        let s = StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        };
        assert!(!s.is_terminal());
        assert!(!s.is_failed());
    }

    // ── derive_phase ──────────────────────────────────────────────────

    #[test]
    fn only_an_agent_whose_sandbox_is_gone_needs_another() {
        let at = Utc::now();
        let failed = || StageStatus::Failed {
            at,
            reason: "gone".into(),
        };
        let stopped = || StageStatus::Stopped {
            at,
            reason: "user".into(),
        };
        let submitted = || StageStatus::Submitted { tx_hash: None, at };
        for (stage, sandbox, needed) in [
            (failed(), Some("sb-1"), true),
            (failed(), None, true),
            (stopped(), Some("sb-1"), true),
            (submitted(), Some("sb-1"), false),
            (submitted(), None, true),
            (StageStatus::NotStarted, None, true),
            (StageStatus::NotStarted, Some("sb-1"), false),
            (StageStatus::Confirmed { at }, Some("sb-1"), false),
            (StageStatus::Confirmed { at }, None, false),
        ] {
            let mut d = crate::mocks::deployment_fixture(SealId::ZERO);
            d.sandbox_id = sandbox.map(Into::into);
            d.container_stage = stage;
            assert_eq!(
                d.needs_fresh_sandbox(),
                needed,
                "{:?}, {sandbox:?}",
                d.container_stage
            );
        }
    }

    #[test]
    fn derive_phase_failed_short_circuits() {
        // Even if container is Confirmed, a Failed mint dominates.
        let phase = derive_phase(
            &StageStatus::Confirmed { at: Utc::now() },
            &StageStatus::Failed {
                at: Utc::now(),
                reason: "x".into(),
            },
            &StageStatus::Confirmed { at: Utc::now() },
        );
        assert_eq!(phase, DeploymentPhase::Failed);
    }

    #[test]
    fn derive_phase_running_when_container_confirmed() {
        let phase = derive_phase(
            &StageStatus::NotStarted, // even if storage isn't done
            &StageStatus::NotStarted,
            &StageStatus::Confirmed { at: Utc::now() },
        );
        assert_eq!(phase, DeploymentPhase::Running);
    }

    #[test]
    fn derive_phase_deploying_when_container_coming_up() {
        // storage + mint done, container Submitted (booting) → Deploying.
        let phase = derive_phase(
            &StageStatus::Confirmed { at: Utc::now() },
            &StageStatus::Confirmed { at: Utc::now() },
            &StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
        );
        assert_eq!(phase, DeploymentPhase::Deploying);
    }

    #[test]
    fn derive_phase_deploying_when_nothing_started() {
        let phase = derive_phase(
            &StageStatus::NotStarted,
            &StageStatus::NotStarted,
            &StageStatus::NotStarted,
        );
        assert_eq!(phase, DeploymentPhase::Deploying);
    }

    #[test]
    fn derive_phase_offline_when_minted_container_failed() {
        // Minted agent whose container failed/crashed → Offline (NOT Failed —
        // the agent exists on chain; bring it back online via create).
        let phase = derive_phase(
            &StageStatus::Confirmed { at: Utc::now() },
            &StageStatus::Confirmed { at: Utc::now() },
            &StageStatus::Failed {
                at: Utc::now(),
                reason: "agent unreachable".into(),
            },
        );
        assert_eq!(phase, DeploymentPhase::Offline);
    }

    #[test]
    fn derive_phase_offline_when_minted_container_reset() {
        // Container track reset to NotStarted on ownership transfer
        // (reset_container_track) while storage + mint stay Confirmed → Offline.
        let phase = derive_phase(
            &StageStatus::Confirmed { at: Utc::now() },
            &StageStatus::Confirmed { at: Utc::now() },
            &StageStatus::NotStarted,
        );
        assert_eq!(phase, DeploymentPhase::Offline);
    }

    // ── JobPayload variant serde — guards against silent variant rename ─
    //
    // Both ResumeDeploy and SandboxRecreate are dispatched by `kind`
    // (rename_all=snake_case). If anyone renames the Rust variant
    // without realising the on-disk JSON shape changes, queued jobs
    // pre-rename will fail to deserialize at claim time. Pin the
    // exact wire format.
    #[test]
    fn job_payload_resume_deploy_kind_is_resume_deploy() {
        let p = JobPayload::ResumeDeploy {
            seal_id: B256::ZERO,
            artifacts: Vec::new(),
            sandbox_envelope: None,
        };
        let v: serde_json::Value = serde_json::to_value(&p).unwrap();
        assert_eq!(v["kind"], "resume_deploy");
    }

    #[test]
    fn job_payload_sandbox_recreate_kind_is_sandbox_recreate() {
        let p = JobPayload::SandboxRecreate {
            seal_id: B256::ZERO,
            sandbox_envelope: SandboxEnvelope {
                wallet_address: Address::ZERO,
                signed_message_b64: String::new(),
                wallet_signature: Bytes::new(),
            },
        };
        let v: serde_json::Value = serde_json::to_value(&p).unwrap();
        assert_eq!(v["kind"], "sandbox_recreate");
    }

    // Silence unused-import warnings when feature flags shift.
    #[allow(dead_code)]
    fn _unused_compile_check(_: U256) {}
}

// ── /provision ──────────────────────────────────────────────────────────
/// `POST /provision`. `certificate` is the container's
/// `SANDBOX_SEAL_ATTESTATION` object, sent verbatim and only when
/// `GET /provision` reported `certificate_required`. Every request carries a
/// fresh boot claim signed by the container key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionRequest {
    pub seal_id: SealId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::image_attestation::Certificate>,
    pub boot_ticket: String,
    pub boot_generation: i64,
    pub boot_id: B256,
    /// Unix nanoseconds; strictly increasing across attempts of one boot.
    pub boot_started_at: i64,
    /// The sealed program the loader verified and started (sealed/LAYERS.md
    /// §10): sent only under the layered flow (`GET /provision` answered
    /// `layered`), and then signed into the claim as ProvisionBoot.v2.
    /// LEGACY(v1): optional for a container that sends none and claims with
    /// ProvisionBoot.v1 (`legacy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_hash: Option<B256>,
    /// This boot's one-time ML-KEM-768 public key (1184 bytes). Sent only when
    /// `GET /provision` answered `hybrid_kem`, together with `sealed_hash`, and
    /// signed into the claim as ProvisionBoot.v3. Every ciphertext of the
    /// answer is then hybrid (`hybrid_kem`): to this key and the container key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_public_key: Option<Bytes>,
    pub container_signature: Bytes,
}

impl ProvisionRequest {
    pub fn kem_key(&self) -> Option<&[u8]> {
        self.kem_public_key.as_ref().map(|key| key.as_ref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionResponse {
    pub encrypted_agent_seal_priv: Bytes,
    /// The owner's settings document, ECIES-encrypted to the SAME
    /// container key the seal key went to. Omitted when the agent has
    /// no stored document. Rides `/provision` because that call runs on
    /// EVERY boot including a resume, whereas the sandbox env is supplied
    /// only at container create — a resumed container would otherwise come
    /// up unconfigured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_settings: Option<Bytes>,
    /// The owner's credential set for this agent (`auth::credentials`) with
    /// the container's writebacks merged in and the ownership epoch it was
    /// signed for, ECIES-encrypted to the same container key. Omitted when
    /// there is no set for the current ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_credentials: Option<Bytes>,
    /// Where and with which keys this agent stores its data
    /// (`agent_storage::StorageAccess`), ECIES-encrypted to the same container
    /// key. Omitted when it stores as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_storage: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commits: Option<String>,
    /// The block of the last save this attestor sent for the agent: a chain
    /// node that is behind it shows an older version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_block: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_word: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Address>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first_data: Vec<B256>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub files_ahead: bool,
    /// ECIES-encrypted `{"token":"<64 lowercase hex>"}`: the opaque per-boot
    /// status token. The attestor stores only its SHA-256.
    pub encrypted_status_binding: Bytes,
    pub owner_since: Option<i64>,
    /// The agent's post-quantum root (32 bytes; `CryptoModule::derive_pq_root`).
    /// Only in a hybrid answer, and only with `ATTESTOR_PQ_KEYS_ENABLED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_pq_root: Option<Bytes>,
    /// sealed is to seal data keys on chain in the hybrid form, and to move the
    /// agent off ECIES ones (`ATTESTOR_PQ_DATA_KEYS_ENABLED`). Only with the root.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hybrid_data_keys: bool,
}

// ── /status ─────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerReportStatus {
    Starting,
    Running,
    /// Owner-recoverable condition (e.g. agent wallet has insufficient
    /// funds for the drift-publish transaction, or settings that give the
    /// agent no model). Agent itself is operational; this is a prompt for
    /// the owner to act, not a system failure. Surfaces as a
    /// `WsEvent::ContainerWarning` and as the row's `container_status`;
    /// the container stage records it as running, and sealed re-emits it
    /// on every heartbeat while the condition holds.
    Warning,
    Error,
    Stopping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub seal_id: SealId,
    pub status: ContainerReportStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    /// The per-boot status token handed out by `/provision`.
    pub status_binding: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_digest: Option<B256>,
    /// Credential requests waiting for the owner (sealed's credential
    /// store). Present only in `StatusReport.v3`, which signs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_pending: Option<u32>,
    /// Raw ECDSA signature (65 bytes, V ∈ {27,28}) produced by the
    /// container's `agentSeal_priv` over `keccak256(canonical_message)`,
    /// where `canonical_message` is a colon-joined ASCII string
    /// reconstructed server-side from the fields above. See
    /// `auth::status::canonical_message`. This matches the attestation
    /// signing style of `/provision` (TEE machine-to-machine, no
    /// EIP-191 prefix, no JSON/base64 envelope).
    pub agent_seal_signature: Bytes,
}

// ── /settings ───────────────────────────────────────────────────────────
//
// The owner's configuration document. attestor is a dumb store here: it
// keeps the blob, hands it to the container, and refuses a write that is
// not signed by the agent's current on-chain owner. Nothing below mirrors
// the document's fields — that knowledge lives in the sealed container.

/// Body of `POST /settings`.
///
/// `settings` is captured as a `RawValue` (the bytes exactly as they arrived)
/// so the sha256 digest carried in the signed `X-Auth-Message` can be checked
/// against what the owner actually signed. Re-serializing a parsed `Value`
/// would re-order object keys and break a signature made over the client's
/// own encoding.
///
/// The write is compare-and-swap: the signed message also carries the
/// `settings_version` the writer believes is current, and the write lands
/// only if it still matches (409 with the current version otherwise). There
/// is no field for it here — it is signed, not asserted.
///
/// No `Debug` derive on purpose: the document is the owner's and must never
/// reach a log line.
#[derive(Deserialize)]
pub struct SettingsWriteRequest {
    pub seal_id: SealId,
    pub settings: Box<serde_json::value::RawValue>,
    /// The same base version the signed message carries, echoed in the body
    /// for readability. Unsigned, so it decides nothing — the route only
    /// refuses a request whose two copies disagree, which catches a client
    /// that built the body and the signature from different reads.
    #[serde(default)]
    pub base_version: Option<i64>,
}

/// Body of `POST /settings/seed` — the CONTAINER handing back a document it
/// recovered from a pre-settings-channel chain role, so the recovery survives
/// the container being recreated. Signed with the agentSeal (no owner is
/// present at boot), which makes it strictly weaker than an owner write:
/// seed-only, never an overwrite.
#[derive(Deserialize)]
pub struct SettingsSeedRequest {
    pub seal_id: SealId,
    pub settings: Box<serde_json::value::RawValue>,
    pub agent_seal_signature: Bytes,
}

// ── /restart ────────────────────────────────────────────────────────────
/// Request body for `POST /start` and `POST /stop` — both lifecycle
/// operations on an existing sandbox. `sandbox_envelope` is owner-signed
/// canonical message with `action="start"` (or `"stop"`) and
/// `resource_id=<sandbox_id>`; attestor relays it to sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleRequest {
    pub seal_id: SealId,
    pub owner: Address,
    pub sandbox_envelope: SandboxEnvelope,
    /// Optional framework name for reset/first-start: keeps the row's
    /// recorded framework in sync when the owner switches harness (the SDK
    /// resolves the sealed image from the same name). Validated against the
    /// supported list; absent = leave the row as-is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
}

/// Request body for `POST /retry` — owner-triggered recovery.
///
/// `sandbox_envelope` (action="create", signed by the current owner) is
/// required: the API answers `401` without it. It also lets a single
/// /retry call recreate the sandbox when c is Failed/Stopped: after
/// storage/mint retry runs, the worker reuses the envelope to spawn a
/// fresh container, avoiding a second wallet popup. Pure storage/mint
/// recovery (c healthy) ignores the envelope. `owner` is informational
/// and never used for authorisation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryRequest {
    pub seal_id: SealId,
    pub owner: Address,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_envelope: Option<SandboxEnvelope>,
}

// ── Crypto outputs ──────────────────────────────────────────────────────
#[derive(Debug, Clone)]
pub struct AgentSealKeyPair {
    pub address: Address,
    pub pub_key: Vec<u8>, // 33-byte compressed secp256k1
    pub priv_key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryCall {
    pub to: Address,
    pub value: U256,
    pub input: Bytes,
}

// ── Chain: mint params + receipt ────────────────────────────────────────
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntelligentData {
    pub description: String,
    pub data_hash: DataHash,
}

#[derive(Debug, Clone)]
pub struct MetadataEntry {
    pub key: String,
    pub value: Bytes,
}

#[derive(Debug, Clone)]
pub struct MintParams {
    pub to: Address,
    pub agent_uri: String,
    pub metadata: Vec<MetadataEntry>,
    pub intelligent_datas: Vec<IntelligentData>,
    pub sealed_keys: Vec<Bytes>,
    pub agent_seal: Address,
    pub seal_id: SealId,
}

/// `POST /merge/keys` — a clone's sealed asks for its source's current data
/// keys before an upstream merge (docs/clone-merge.md). Authenticated by the
/// clone's agentSeal over `MergeKeys.v1:0x<seal>:<timestamp>` (raw keccak,
/// like `/status`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeKeysRequest {
    /// The clone's seal.
    pub seal_id: SealId,
    /// Unix seconds; refused outside ±`MERGE_KEYS_MAX_SKEW_SECS`.
    pub timestamp: i64,
    pub agent_seal_signature: Bytes,
    /// LEGACY(ecies-data-key): the source's keys as of this block instead of its current ones,
    /// for the version the clone last merged. Not signed: the answer is sealed to the clone
    /// either way, and an attestor from before this field answers with the current keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<u64>,
    /// The token of the boot that asks, as `POST /agent/commit` has it. Not signed, like `block`.
    /// A sealed from before this field leaves it out and hears nothing about 0G Storage v2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_binding: Option<String>,
}

/// One of the source's current iData entries with its data key sealed to the
/// clone's agentSeal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MergeKeyEntry {
    pub data_description: String,
    pub data_hash: B256,
    pub sealed_key: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeKeysResponse {
    pub source_agent_id: AgentId,
    pub entries: Vec<MergeKeyEntry>,
    /// What to read the source's files with (`agent_storage::StorageAccess`
    /// without `write`), ECIES-encrypted to the clone's agentSeal like the
    /// entries' keys. Omitted when none of them is on the new storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_read: Option<Bytes>,
}

/// Clone mint parameters (policy mode, issue #133; owner mode on CloneGate
/// 1.2.0+) — mirrors AgenticID `cloneFrom`'s calldata. The attestor performs the TEE re-seal off-chain
/// (fresh agentSeal derivation, decrypt + re-encrypt under the clone's new
/// seal) and submits the result; on chain the owner-configured
/// `ICloneAuthorizer` is consulted ATOMICALLY with the mint, so a deny or a
/// stale-data revert rolls the whole tx back (no verify-mint race).
#[derive(Debug, Clone)]
pub struct CloneFromParams {
    /// Source token being forked.
    pub source_agent_id: AgentId,
    /// Owner of the clone.
    pub to: Address,
    /// The live source dataHashes the re-sealed keys correspond to — must
    /// match on-chain storage at mint time, else the tx reverts
    /// (`AgenticIDCloneDataHashMismatch`) and the worker retries the re-seal.
    pub data_hashes: Vec<B256>,
    /// Re-sealed ciphertexts (one per source iData, sealed to the clone's
    /// new agentSeal).
    pub sealed_keys: Vec<Bytes>,
    /// The clone's fresh agentSeal address.
    pub agent_seal: Address,
    /// Fresh sealId for the clone.
    pub seal_id: SealId,
    /// Buyer wallet (passed through to the authorizer so purchases can bind
    /// to buyers even though the attestor EOA submits the tx).
    pub caller: Address,
    /// The live authorizer address (audit + forwarded by the tx itself via
    /// the on-chain storage lookup; recorded here for tracing).
    pub authorizer: Address,
    /// Opaque buyer-supplied bytes forwarded to `canClone`.
    pub auth_data: Bytes,
}

#[derive(Debug, Clone)]
pub struct ReceiptSummary {
    pub tx_hash: TxHash,
    pub block_number: u64,
    pub success: bool,
    /// Extracted from `Registered(agentId, ...)` event when present.
    pub agent_id: Option<AgentId>,
}

#[derive(Debug, Clone)]
pub enum TransactionOutcome {
    Unknown,
    Pending,
    Mined(ReceiptSummary),
}

// ── Jobs ────────────────────────────────────────────────────────────────
//
// `PostgresJobQueue` stores JobPayload as plain JSON in `jobs.payload`. The
// attestor's Postgres lives on the tapp FDE volume (`x-tapp: data:
// encrypted` in docker-compose.yml). A payload carries iData plaintexts and
// owner envelopes (with their user-supplied env), so a row holds it only
// while the job is pending: claiming the job, or failing it unrun, clears it.

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobPayload {
    Deploy {
        seal_id: SealId,
        owner: Address,
        /// Complete, owner-signed iData — checked at the deploy edge
        /// (`i_data_validate::deploy_framework`); the worker encrypts
        /// and mints it verbatim (WYSIWYS, no synthesis).
        i_data: Vec<IDataInput>,
        /// Public display fields propagated from `DeployRequest`. The worker
        /// assembles them into the AgentCard JSON after mint.
        name: String,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image: Option<String>,
        /// `None` = mint-only (no container provisioned; agent lands Offline,
        /// brought online later via SandboxStart). `Some` provisions as usual.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox_envelope: Option<SandboxEnvelope>,
        /// The container waits for the owner's credential set before it is
        /// created (`DeployRequest::await_credentials`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        await_credentials: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        await_storage_card: bool,
    },
    /// Resume a previously stopped sandbox. Worker calls
    /// `SandboxClient::start(seal_id, envelope)` which relays to
    /// `POST /api/sandbox/:id/start`.
    SandboxStart {
        seal_id: SealId,
        sandbox_envelope: SandboxEnvelope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegation: Option<(Address, B256)>,
    },
    /// Stop a running sandbox. Worker calls
    /// `SandboxClient::stop(seal_id, envelope)` which relays to
    /// `POST /api/sandbox/:id/stop`.
    SandboxStop {
        seal_id: SealId,
        sandbox_envelope: SandboxEnvelope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegation: Option<(Address, B256)>,
    },
    /// Recreate the sandbox from scratch — used to recover an
    /// `inactive` agent whose previous sandbox never completed
    /// attestation (or was deleted on the sandbox side). Worker calls
    /// `SandboxClient::create` with the freshly-signed (action=create)
    /// envelope, persists the new sandbox_id, and re-uploads the
    /// AgentCard so its `url` field reflects the new sandbox.
    SandboxRecreate {
        seal_id: SealId,
        sandbox_envelope: SandboxEnvelope,
    },
    /// Owner-triggered recovery dispatched by `POST /retry`. Three
    /// behaviours, applied in order:
    ///   1. storage Failed → re-upload from cached ciphertext
    ///   2. mint Failed → query chain (idempotency) then resubmit
    ///   3. After 1+2: if c is healthy, run phase 2; otherwise, if
    ///      `sandbox_envelope` is provided, run the same SandboxRecreate
    ///      flow (admin_delete old + spawn fresh + phase 2 with new
    ///      sandbox_id). Without an envelope, recovery stops here and
    ///      the user has to click again with a fresh signature.
    ///
    /// The unified envelope-bearing path lets the FE collapse "Continue
    /// deploy" + "Bring back online" into a single button while still
    /// honouring Daytona's per-action wallet auth requirement.
    ResumeDeploy {
        seal_id: SealId,
        /// Pre-mint resume context, carried by the job itself. Populated by
        /// `/retry` from the deployment's `i_data` only when the agent isn't
        /// minted yet; empty once minted (post-mint the authoritative iData is
        /// read from chain). Held in the job row only until a worker claims
        /// it, same as `Deploy`'s inputs.
        #[serde(default)]
        artifacts: Vec<IDataArtifact>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox_envelope: Option<SandboxEnvelope>,
    },
    /// Force-tear-down a seal-bound agent's sandbox after its token was
    /// transferred (Layer 2 of the seal-bound-transfer ownership work).
    /// Enqueued by the indexer's `on_transfer`; the worker `admin_delete`s
    /// the container so the prior owner's still-running instance stops.
    /// No envelope — uses the attestor's admin signer, not an owner envelope.
    /// No-op when the deployment has no sandbox_id (non-seal / never-provisioned).
    SandboxTeardown {
        seal_id: SealId,
        #[serde(default)]
        expected_sandbox_id: Option<String>,
    },
    /// Clone an existing agent's iData into a brand-new agent owned by
    /// `target_owner`. The worker re-seals each iData `data_key` from the
    /// source agentSeal to the clone's new agentSeal (source storage roots
    /// are reused, not re-uploaded), mints via `registerWithSeal` (owner
    /// mode) or the policy-gated `cloneFrom` (contract mode), and finalizes
    /// identity — the clone lands Offline (its owner brings it online
    /// later). `name`/`description`/`image` are resolved at the route
    /// (override or copied from the source card).
    Clone {
        new_seal_id: SealId,
        source_seal_id: SealId,
        target_owner: Address,
        name: String,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image: Option<String>,
        /// Which mint path + policy context the worker must use (issue #133).
        /// Defaults to owner mode for pre-existing serialized jobs.
        #[serde(default)]
        authorization: JobCloneAuth,
        /// Owner mode: the source owner who signed (`JobCloneAuth::with_owner_signer`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_signer: Option<Address>,
    },
}

impl JobPayload {
    /// The serde `kind` tag.
    pub fn kind(&self) -> &'static str {
        match self {
            JobPayload::Deploy { .. } => "deploy",
            JobPayload::SandboxStart { .. } => "sandbox_start",
            JobPayload::SandboxStop { .. } => "sandbox_stop",
            JobPayload::SandboxRecreate { .. } => "sandbox_recreate",
            JobPayload::ResumeDeploy { .. } => "resume_deploy",
            JobPayload::SandboxTeardown { .. } => "sandbox_teardown",
            JobPayload::Clone { .. } => "clone",
        }
    }

    /// The seal the job acts on; for a clone, the new seal.
    pub fn seal_id(&self) -> SealId {
        match self {
            JobPayload::Deploy { seal_id, .. }
            | JobPayload::SandboxStart { seal_id, .. }
            | JobPayload::SandboxStop { seal_id, .. }
            | JobPayload::SandboxRecreate { seal_id, .. }
            | JobPayload::ResumeDeploy { seal_id, .. }
            | JobPayload::SandboxTeardown { seal_id, .. } => *seal_id,
            JobPayload::Clone { new_seal_id, .. } => *new_seal_id,
        }
    }

    pub fn completes_identity(kind: &str) -> bool {
        matches!(
            kind,
            "deploy" | "clone" | "resume_deploy" | "sandbox_recreate"
        )
    }

    /// When the job stops being runnable (unix seconds): the owner envelope's
    /// `expires_at` for the jobs whose only effect is relaying that envelope
    /// to the sandbox provider, which refuses an expired one. `None` for jobs
    /// whose work outlives the envelope: a deploy or retry still mints and
    /// finalizes the agent, and only its container step fails on a stale
    /// envelope, on its own terms.
    pub fn expires_at(&self) -> anyhow::Result<Option<i64>> {
        match self {
            Self::SandboxStart {
                sandbox_envelope, ..
            }
            | Self::SandboxStop {
                sandbox_envelope, ..
            }
            | Self::SandboxRecreate {
                sandbox_envelope, ..
            } => Ok(Some(sandbox_envelope.expires_at()?)),
            Self::Deploy { .. }
            | Self::ResumeDeploy { .. }
            | Self::SandboxTeardown { .. }
            | Self::Clone { .. } => Ok(None),
        }
    }
}

/// Why `JobQueue::reap` failed a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapCause {
    /// Running, but its worker stopped heartbeating.
    Abandoned,
    /// Pending when its owner envelope expired; never ran.
    Expired,
}

/// A job `JobQueue::reap` marked failed. `kind`/`seal_id` are `None` only on
/// rows written before those columns existed.
#[derive(Debug, Clone, PartialEq)]
pub struct ReapedJob {
    pub id: JobId,
    pub kind: Option<String>,
    pub seal_id: Option<SealId>,
    pub cause: ReapCause,
    /// When a worker took the job; None when none did. What the row says since
    /// then can tell by itself how the request went on.
    pub taken_at: Option<chrono::DateTime<chrono::Utc>>,
    /// A later job of the same agent is waiting, running or done: it tells
    /// the owner, so the reaped one stays silent.
    pub followed: bool,
}

/// What `DeploymentRepo::resolve_abandoned_stages` changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AbandonedStages {
    pub storage_failed: bool,
    pub mint_failed: bool,
    pub container_deadline_set: bool,
}

/// Mint-path selector carried on `JobPayload::Clone` (issue #133).
///
/// - `Owner` — owner mode: the source owner's EIP-191 signature, verified at
///   the route against live `ownerOf`. The signer travels beside it, in the
///   job's and the recipe's `owner_signer`, so an attestor from before the
///   clone merge still reads the job and the row (as plain owner mode).
/// - `OwnerSigned` — owner mode with its signer, the form the worker acts on
///   (`with_owner_signer`): mints through CloneGate `cloneFrom` with
///   `caller = signer` (CloneGate 1.2.0 allows the source's current owner
///   without a policy and records lineage); against an older gate, or with no
///   gate configured, through `registerWithSeal`. Never written: the dev
///   test image of 2026-12-01 wrote it, and those rows are still read.
///   `Owner` without a signer (accepted before the signer was recorded)
///   mints through `registerWithSeal`, no lineage (the lineage backfill
///   records it later).
/// - `Contract` — the marketplace path: mint via CloneGate `cloneFrom`, whose
///   on-chain policy consult is ATOMIC with the mint (the authoritative
///   gate; the route's eth_call pre-check was UX only). Carries the policy
///   context so the mint tx can bind `caller` + `auth_data`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum JobCloneAuth {
    Owner,
    OwnerSigned {
        /// The source owner who signed the owner-mode request (proven at the
        /// route against live `ownerOf`).
        signer: Address,
    },
    Contract {
        /// The authorizer read live from `cloneAuthorizerOf(source)` at the
        /// route (recorded for the mint + audit trail).
        authorizer: Address,
        /// Opaque bytes the buyer supplied; forwarded to `canClone` on chain.
        auth_data: Bytes,
        /// The wallet that initiated the /clone request (the buyer —
        /// proven by the intent signature at the route).
        caller: Address,
    },
}

impl JobCloneAuth {
    /// The form the worker acts on: `Owner` with the signer carried beside it
    /// becomes `OwnerSigned`; anything else stays as it is.
    pub fn with_owner_signer(self, owner_signer: Option<Address>) -> Self {
        match (self, owner_signer) {
            (Self::Owner, Some(signer)) => Self::OwnerSigned { signer },
            (other, _) => other,
        }
    }
}

impl Default for JobCloneAuth {
    fn default() -> Self {
        Self::Owner
    }
}

/// The static recipe of a clone, persisted on the clone's deployment row at
/// accept (issue #147). Everything here is immutable INTENT — source, target
/// metadata, and the verified authorization fact. The perishable half (live
/// iData, seal derivations, re-sealed keys) is deliberately absent: /retry
/// recomputes it from chain + KMS so the materials are fresh by construction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloneRetryParams {
    pub source_seal_id: SealId,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default)]
    pub authorization: JobCloneAuth,
    /// Owner mode: the source owner who signed (`JobCloneAuth::with_owner_signer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signer: Option<Address>,
}
