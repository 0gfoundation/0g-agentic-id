//! Real 0g-sandbox HTTP client + shared envelope verification helpers.
//!
//! The envelope (`SandboxEnvelope`) is user-signed EIP-191 over a canonical
//! JSON schema defined by 0g-sandbox. The attestor's job is to *relay*
//! it verbatim — sandbox's own middleware does authoritative verification.
//! We still perform a defense-in-depth check at `/deploy` time so obviously
//! bad requests are rejected before hitting the worker.

use crate::retry::{retry_send_starting_by, RetryPolicy};
use crate::traits::SandboxClient;
use crate::types::{SandboxCreateResponse, SandboxEnvelope, SandboxInfo, SealId};
use alloy::primitives::{keccak256, Address};
use async_trait::async_trait;
use base64::Engine;
use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// Error from a sandbox-provider HTTP call, carrying the HTTP status so
/// callers can classify transient/recoverable vs fatal conditions WITHOUT
/// string-matching the body. The 0g-sandbox provider is a transparent proxy
/// over daytona and returns no structured error code — only an HTTP status +
/// a free-text body — so status is the primary signal and `message` is the
/// raw body for context/logging.
#[derive(Debug, Clone)]
pub struct SandboxError {
    /// Operation that failed: "create" | "start" | "stop" | "admin_delete" | …
    pub op: String,
    /// HTTP status from the provider, when the call reached it. `None` when
    /// the call was refused before it was sent (e.g. an owner envelope that
    /// does not match the provider). Transport failures are plain errors,
    /// not `SandboxError`.
    pub status: Option<u16>,
    /// Raw response body, or the reason the call was not sent.
    pub message: String,
}

impl SandboxError {
    pub fn has_no_room(&self) -> bool {
        self.status == Some(503) && self.message.contains("has no room")
    }

    pub fn has_a_full_disk(&self) -> bool {
        self.status == Some(503) && self.message.contains("disk is nearly full")
    }

    pub fn new(op: impl Into<String>, status: u16, message: impl Into<String>) -> Self {
        Self {
            op: op.into(),
            status: Some(status),
            message: message.into(),
        }
    }

    /// True when the condition clears on its own or with a top-up, so the
    /// call can simply be made again later (a state-transition lock, the ~90s
    /// post-stop backup, a rate limit, an upstream RPC hiccup, or a
    /// top-up-able balance gap).
    /// Classification is by HTTP status; see the 0g-sandbox provider error
    /// map. The two body checks below are only because the provider can't
    /// disambiguate by status alone (it has no structured error codes and
    /// flattens daytona's conflict to 400 — both tracked upstream).
    pub fn is_transient(&self) -> bool {
        match self.status {
            // Conflict (state transition / lock held), request timeout, rate
            // limit → wait and retry.
            Some(408) | Some(409) | Some(429) => true,
            // Provider / upstream faults (RPC check failures = 502, broker
            // deposit timeout = 504, etc.) → retry.
            Some(s) if s >= 500 => true,
            // 402: a balance gap is top-up-recoverable; a "not acknowledged"
            // 402 is fatal (owner must acknowledge on chain first).
            Some(402) => !self.message.to_lowercase().contains("acknowledg"),
            // 400 is normally a fatal validation error — EXCEPT daytona
            // flattens its "operation already in progress" conflict to 400
            // (should be 409; tracked upstream). Only that one is transient.
            Some(400) => self.message.to_lowercase().contains("in progress"),
            _ => false,
        }
    }
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(s) => write!(f, "sandbox {}: {} — {}", self.op, s, self.message),
            None => write!(f, "sandbox {}: {}", self.op, self.message),
        }
    }
}

impl std::error::Error for SandboxError {}

// ── Canonical signed message schema (matches go-sandbox signedRequest) ──
//
// Field order matters: Go's json.Marshal emits fields in struct declaration
// order, and that byte sequence is what's signed. serde with `rename_all =
// "snake_case"` and this field order reproduces the same JSON when
// re-serialized, though the primary use is *parsing* the base64'd bytes
// that the client already serialized.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSignedMessage {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agentic_id: Option<crate::auth::operator::RuntimeBinding>,
    pub expires_at: i64,
    pub nonce: String,
    pub payload: serde_json::Value,
    /// Destination provider binding (0g-sandbox#93, anti cross-provider
    /// replay): the provider's stable application signer address. Omitted-when-absent keeps
    /// the legacy byte layout; the provider rejects a mismatch, and (once
    /// AUTH_STRICT flips) requires it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub resource_id: String,
}

/// Why an owner's start or stop is refused: the envelope names a sandbox
/// other than the deployment's current one.
pub const NOT_CURRENT_SANDBOX: &str =
    "the signed sandbox is not this agent's current sandbox; refresh and sign again";

/// Whether an owner-signed lifecycle envelope names `sandbox_id`, the
/// deployment's current sandbox. The provider acts on the envelope's
/// `resource_id`, while the attestor checks and records the deployment's
/// sandbox, so a start or stop is relayed only when the two are the same.
/// An envelope that does not decode names no sandbox, and a deployment
/// without a sandbox has none to name.
pub fn envelope_names_sandbox(envelope: &SandboxEnvelope, sandbox_id: Option<&str>) -> bool {
    let Some(sandbox_id) = sandbox_id.filter(|id| !id.is_empty()) else {
        return false;
    };
    base64::engine::general_purpose::STANDARD
        .decode(envelope.signed_message_b64.as_bytes())
        .ok()
        .and_then(|bytes| parse_signed_object::<CanonicalSignedMessage>(&bytes).ok())
        .is_some_and(|canonical| canonical.resource_id == sandbox_id)
}

/// Compute the EIP-191 `personal_sign` digest for arbitrary bytes.
///
/// digest = keccak256("\x19Ethereum Signed Message:\n{len}" || msg)
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    format!("0x{}", hex::encode(sha2::Sha256::digest(bytes)))
}

pub fn sha256_hex_matches(signed: &str, bytes: &[u8]) -> bool {
    let computed = sha256_hex(bytes);
    let digits = computed.trim_start_matches("0x");
    let signed_digits = if signed.len() == 66 {
        signed
            .strip_prefix("0x")
            .or_else(|| signed.strip_prefix("0X"))
            .unwrap_or_default()
    } else {
        signed
    };
    signed_digits.len() == digits.len() && signed_digits.eq_ignore_ascii_case(digits)
}

pub fn eip191_digest(msg: &[u8]) -> [u8; 32] {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", msg.len());
    let mut buf = Vec::with_capacity(prefix.len() + msg.len());
    buf.extend_from_slice(prefix.as_bytes());
    buf.extend_from_slice(msg);
    keccak256(&buf).0
}

#[derive(Debug)]
pub struct SignedObjectParseError(pub String);

impl std::fmt::Display for SignedObjectParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignedObjectParseError {}

pub fn parse_signed_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> anyhow::Result<T> {
    let is_json_ws = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r');
    if bytes.iter().find(|b| !is_json_ws(b)).is_none_or(|b| *b != b'{') {
        return Err(anyhow::Error::new(SignedObjectParseError(
            "a signed message is a JSON object, not any other JSON value".to_owned(),
        )));
    }
    serde_json::from_slice(bytes).map_err(|e| {
        anyhow::Error::new(SignedObjectParseError(format!(
            "signed JSON parse failed: {e}"
        )))
    })
}

/// Verify envelope integrity at the attestor edge.
///
/// Checks:
///   1. `signed_message_b64` decodes to valid UTF-8 JSON.
///   2. Signature length is 65 bytes, V ∈ {27, 28, 0, 1}.
///   3. EIP-191 recover(signature, digest) == `envelope.wallet_address`.
///   4. Decoded message fields are returned for further inspection.
///
/// Returns the parsed `CanonicalSignedMessage` on success.
pub fn verify_envelope(
    envelope: &SandboxEnvelope,
    crypto: &dyn crate::traits::CryptoModule,
) -> anyhow::Result<CanonicalSignedMessage> {
    let msg_bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.signed_message_b64.as_bytes())
        .map_err(|e| anyhow::anyhow!("envelope: base64 decode failed: {e}"))?;

    let digest = eip191_digest(&msg_bytes);
    let recovered = crypto
        .recover_signer(&digest, envelope.wallet_signature.as_ref())
        .map_err(|e| anyhow::anyhow!("envelope: recover_signer failed: {e}"))?;

    if recovered != envelope.wallet_address {
        anyhow::bail!(
            "envelope: signer mismatch (recovered {}, declared {})",
            recovered,
            envelope.wallet_address
        );
    }

    let parsed: CanonicalSignedMessage = parse_signed_object(&msg_bytes)?;

    Ok(parsed)
}

// ── HTTP client against the real 0g-sandbox service ────────────────────

/// Pre-derived signing material for admin-flavored sandbox calls
/// (currently `force-stop` for orphan cleanup). Holds the attestor's
/// stable application secp256k1 key + the matching ETH address, so each admin
/// call avoids re-deriving the address from priv.
pub struct AdminSigner {
    priv_key: [u8; 32],
    address: Address,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProviderView {
    Running,
    StartPending,
    StartStuck,
    Draining,
    Down,
    Missing,
    /// It does not run, but it is still there with the agent's disk, and a
    /// start can bring it back.
    Crashed,
    Broken,
    Unknown,
}

/// The reason of a row whose sandbox crashed.
pub const CRASHED: &str = "the sandbox failed; start the agent again";

#[derive(Debug, PartialEq, Eq)]
pub enum StageOutcome {
    FollowsSandbox,
    Stopped,
    Failed,
    StartPending,
    Undecided,
}

impl ProviderView {
    pub fn stage_outcome(&self) -> StageOutcome {
        match self {
            ProviderView::Running | ProviderView::Draining | ProviderView::StartStuck => {
                StageOutcome::FollowsSandbox
            }
            ProviderView::Down | ProviderView::Crashed => StageOutcome::Stopped,
            ProviderView::Missing | ProviderView::Broken => StageOutcome::Failed,
            ProviderView::StartPending => StageOutcome::StartPending,
            ProviderView::Unknown => StageOutcome::Undecided,
        }
    }

    pub fn of(state: &str, desired_state: Option<&str>) -> Self {
        const START_STATES: [&str; 7] = [
            "starting",
            "restoring",
            "creating",
            "pulling_snapshot",
            "pending_build",
            "building_snapshot",
            "pending",
        ];
        const END_STATES: [&str; 4] = ["stopped", "stopping", "archived", "archiving"];
        match (state, desired_state) {
            ("build_failed" | "destroyed" | "destroying", _) | (_, Some("destroyed")) => {
                Self::Broken
            }
            ("error", _) => Self::Crashed,
            (s, Some("stopped" | "archived"))
                if s == "started" || START_STATES.contains(&s) =>
            {
                Self::Draining
            }
            ("started", _) => Self::Running,
            (start_state, None) if START_STATES.contains(&start_state) => Self::StartStuck,
            (_, Some("started")) if START_STATES.contains(&state) => Self::StartPending,
            (end_state, _) if END_STATES.contains(&end_state) && desired_state == Some("started") => {
                Self::StartPending
            }
            (end_state, _) if END_STATES.contains(&end_state) => Self::Down,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SandboxGrant {
    pub owner: String,
    pub grantee: String,
    pub actions: Vec<String>,
    pub valid_until: i64,
    pub created_at: i64,
}

impl AdminSigner {
    pub fn address(&self) -> Address {
        self.address
    }
    pub fn from_priv(priv_key: [u8; 32]) -> anyhow::Result<Self> {
        let sk = SigningKey::from_bytes((&priv_key).into())
            .map_err(|e| anyhow::anyhow!("AdminSigner: invalid priv key: {e}"))?;
        let vk = sk.verifying_key();
        let uncompressed = vk.to_encoded_point(false);
        let hash = keccak256(&uncompressed.as_bytes()[1..]);
        let mut addr_bytes = [0u8; 20];
        addr_bytes.copy_from_slice(&hash[12..]);
        Ok(Self {
            priv_key,
            address: Address::from(addr_bytes),
        })
    }

    /// Signs one request to `receiver`, an app that reads 0g-sandbox's signed
    /// messages: bound to the method, path, query and body, for one use within
    /// four minutes. `resource_id` is what the receiver acts on, empty where
    /// its route names nothing.
    pub fn sign_request(
        &self,
        receiver: Address,
        method: &str,
        path_and_query: &str,
        resource_id: &str,
        body: &[u8],
    ) -> anyhow::Result<SignedRequest> {
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let message = serde_json::to_vec(&CanonicalSignedMessage {
            action: format!("{method}:{path_and_query}"),
            body_sha256: Some(sha256_hex(body)),
            agentic_id: None,
            expires_at: chrono::Utc::now().timestamp() + 240,
            nonce: hex::encode(nonce),
            payload: serde_json::Value::Object(Default::default()),
            provider: Some(format!("{receiver:#x}")),
            resource_id: resource_id.to_string(),
        })?;
        let (signed_message, signature, wallet) = HttpSandbox::admin_wallet_headers(self, &message)?;
        Ok(SignedRequest {
            wallet,
            signed_message,
            signature,
        })
    }
}

/// What [`AdminSigner::sign_request`] puts into a request's headers.
#[derive(Clone, Debug)]
pub struct SignedRequest {
    /// `X-Wallet-Address`
    pub wallet: String,
    /// `X-Signed-Message`
    pub signed_message: String,
    /// `X-Wallet-Signature`
    pub signature: String,
}

/// Inject the `publicPorts` allowlist (0g-sandbox#57) into a create body.
/// No-op when `ports` is empty (field omitted → all-ports-public) or when the
/// body already set its own `publicPorts` (an explicit deployer choice wins
/// over the attestor default). Pulled out of `create()` so it's unit-testable
/// without an HTTP round-trip.
fn apply_public_ports(obj: &mut serde_json::Map<String, serde_json::Value>, ports: &[u16]) {
    if ports.is_empty() || obj.contains_key("publicPorts") {
        return;
    }
    obj.insert(
        "publicPorts".into(),
        serde_json::Value::Array(ports.iter().map(|p| serde_json::Value::from(*p)).collect()),
    );
}

const START_ANSWERS_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

fn answered_in_time(verb: &str, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    match verb {
        "start" => request.timeout(START_ANSWERS_WITHIN),
        _ => request,
    }
}

/// One operation keeps the provider, URL, pins and signed envelope from one
/// snapshot. Response bodies are consumed here too, before returning a result.
///
/// The snapshot's lease bounds an idempotent operation as a whole: expiry
/// cancels it, and a caller can repeat it. A non-idempotent one
/// (`RetryPolicy::Strict`: create, owner-signed start/stop) is bounded only
/// in when an attempt may start. An attempt already sent runs to its own
/// request timeout (create 120 s, start 60 s, otherwise the client's 30 s): the provider
/// completes a create or start it received even when the caller goes away,
/// so cutting the request off at the lease would leave that effect behind
/// with no record of it (for a create, a sandbox nothing tracks that bills
/// its owner).
async fn send_text_in_snapshot<F>(
    connection: &crate::identity::SandboxConnection,
    op: &'static str,
    policy: RetryPolicy,
    mut request: F,
) -> anyhow::Result<(reqwest::StatusCode, String)>
where
    F: FnMut() -> reqwest::RequestBuilder,
{
    // Explicit mock/manual connections have no discovery lease.
    let deadline = if connection.expires_at == i64::MAX {
        None
    } else {
        let expires_at = chrono::DateTime::from_timestamp(connection.expires_at, 0)
            .ok_or_else(|| anyhow::anyhow!("invalid sandbox snapshot expiry"))?;
        let remaining = (expires_at - chrono::Utc::now())
            .to_std()
            .map_err(|_| anyhow::anyhow!("sandbox snapshot expired before {op}"))?;
        Some(tokio::time::Instant::now() + remaining)
    };
    let start_by = deadline.filter(|_| policy == RetryPolicy::Strict);
    let send = async {
        let response = retry_send_starting_by(op, policy, start_by, || {
            let request = request();
            async move { request.send().await }
        })
        .await?;
        let status = response.status();
        let body = response.text().await?;
        Ok((status, body))
    };
    let Some(deadline) = deadline.filter(|_| policy == RetryPolicy::Idempotent) else {
        return send.await;
    };
    tokio::select! {
        // Check expiry before polling send again: an elapsed retry backoff
        // must not start another request from an expired snapshot.
        biased;
        _ = tokio::time::sleep_until(deadline) => {
            anyhow::bail!("sandbox snapshot expired during {op}")
        }
        result = send => result,
    }
}

/// The only variables a deployer-signed create may carry: the inference key,
/// in clear (`API_KEY`) or sealed to the agent (`SEAL_SECRET_ENV`), which is
/// all the SDK and the console send. sealed reads every other variable of
/// its own environment as configuration the attestor, the provider or the
/// image sets (or as something it must not trust: CA and time-zone
/// locations, proxy endpoints, the Go runtime's settings), and gives each
/// framework only variables it names itself, so no other owner variable has
/// a consumer.
///
/// LEGACY(model-key): model keys go into the agent's credential set, which
/// reaches every boot through `/provision`. This is the copy sent with the
/// create, for images that read only that. It goes in two steps: once every
/// image reads model keys from the set, clients stop sending it; once no
/// client sends it any more (SDK and CLI releases until then, this one
/// included; this attestor's console until it stores keys in the set;
/// integrators on `sealedSecretEnv`), empty this list, and
/// `secret_env_scheme` in `GET /config` goes with it. Until then every
/// create that carries it is logged ([`check_owner_env`]), which shows when
/// none does.
const OWNER_ENV_KEYS: [&str; 2] = ["API_KEY", "SEAL_SECRET_ENV"];

/// Why an owner-signed create `env` is refused: it names a variable other
/// than [`OWNER_ENV_KEYS`] (shown by its first 64 characters).
fn owner_env_refusal(env: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    env.keys()
        .find(|key| !OWNER_ENV_KEYS.contains(&key.as_str()))
        .map(|key| {
            let key: String = key.chars().take(64).collect();
            format!("canonical.payload.env may carry only API_KEY and SEAL_SECRET_ENV, not {key:?}")
        })
}

/// Check an owner-signed create payload's `env` against [`OWNER_ENV_KEYS`].
/// The routes that accept a create envelope (`/deploy`, `/reset`, `/start`,
/// `/retry`) call this before queueing any work, so the owner gets a 400
/// naming the key instead of a job that fails at the sandbox create;
/// [`apply_attestor_env`] applies the same rule there. A payload with no
/// `env` passes.
pub fn check_owner_env(payload: &serde_json::Value) -> Result<(), String> {
    match payload.get("env") {
        None => Ok(()),
        Some(serde_json::Value::Object(env)) => {
            owner_env_refusal(env).map_or(Ok(()), Err)?;
            note_request_key(env);
            Ok(())
        }
        Some(_) => Err("canonical.payload.env must be a JSON object".into()),
    }
}

/// LEGACY(model-key): log a create that carries the model key with the
/// request, by variable name only, so the operator sees when no client sends
/// it any more ([`OWNER_ENV_KEYS`]).
fn note_request_key(env: &serde_json::Map<String, serde_json::Value>) {
    let carried: Vec<&str> = OWNER_ENV_KEYS
        .iter()
        .copied()
        .filter(|key| env.contains_key(*key))
        .collect();
    if !carried.is_empty() {
        tracing::info!(
            variables = ?carried,
            "LEGACY(model-key): an owner's create carries the model key with the request"
        );
    }
}

/// Overlay the attestor-controlled env (`ATTESTOR_URL` + `extra_env`) onto a
/// create body's `env`, creating the object if the payload has none. An
/// attestor value is written even when empty, which is how an unset attestor
/// setting (e.g. a blank `VERIFIED_FEEDBACK_ADDR`) still reaches the
/// container as unset. Pulled out of `create()` so it is unit-testable
/// without an HTTP round-trip.
///
/// The deployer-signed payload may carry only [`OWNER_ENV_KEYS`]; any other
/// key is refused before anything is written. That covers the attestor's own
/// keys, a key such as `CHAIN_RPC_URL=https://x/` (the runtime joins each
/// entry as `KEY=VALUE`, so it would become a second `CHAIN_RPC_URL` entry
/// beside the attestor's), and the variables sealed's own process would
/// read: `SSL_CERT_FILE`, `HTTPS_PROXY`, `GODEBUG`, `DAYTONA_SANDBOX_ID`
/// (whose later entry would replace the runner's) and the like.
fn apply_attestor_env(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    attestor_public_url: &str,
    extra_env: &[(String, String)],
) -> anyhow::Result<()> {
    let env_val = obj
        .entry("env".to_string())
        .or_insert_with(|| serde_json::Value::Object(Default::default()));
    let env_obj = env_val.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("sandbox create: canonical.payload.env must be a JSON object")
    })?;
    if let Some(why) = owner_env_refusal(env_obj) {
        anyhow::bail!("sandbox create: {why}");
    }
    env_obj.insert(
        "ATTESTOR_URL".into(),
        serde_json::Value::String(attestor_public_url.trim_end_matches('/').to_string()),
    );
    for (k, v) in extra_env {
        env_obj.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    Ok(())
}

pub struct HttpSandbox {
    base_url: String,
    /// Public URL that containers use to reach this attestor. Injected into
    /// the sandbox create body as `env.ATTESTOR_URL`.
    attestor_public_url: String,
    /// Additional `(KEY, VALUE)` pairs injected into the container's env on
    /// top of `ATTESTOR_URL`: the canonical chain / storage / contract config.
    /// The owner-signed payload may set only the inference key variables
    /// (`apply_attestor_env` refuses any other key). This holds for the
    /// containers this attestor creates. A sealed sandbox created at the
    /// provider directly can carry any env, so `/provision` hands the agent
    /// key only to the container this attestor's own create made: the first
    /// provision must present the key the provider certified in that create's
    /// response (`SandboxCreateResponse::container_pubkey`).
    extra_env: Vec<(String, String)>,
    /// Public-port allowlist injected into the create body as `publicPorts`
    /// (0g-sandbox#57). Empty = field omitted = all-ports-public (today's
    /// behavior, and the only safe setting against stock Daytona). Injected
    /// as a DEFAULT only: an explicit `publicPorts` in the owner-signed
    /// payload wins (unlike `seal_id`/`ATTESTOR_URL`, which always
    /// override deployer input).
    public_ports: Vec<u16>,
    /// Attestor's stable app signer, recognized by appId on the sandbox.
    /// None disables admin calls
    /// (orphans get GC'd by sandbox runtime instead).
    admin_signer: Option<AdminSigner>,
    /// The stable provider app signer address — bound into every envelope this
    /// client SIGNS itself (0g-sandbox#93). Relayed owner envelopes are
    /// untouched (the owner binds their own).
    provider_addr: Option<String>,
    http: reqwest::Client,
    discovery: Option<std::sync::Arc<crate::identity::SandboxDiscovery>>,
    /// Checked before every create: AgenticID must still trust this attestor.
    attestor_identity: Option<std::sync::Arc<crate::identity::AttestorDiscovery>>,
    attestor_tls: Option<std::sync::Arc<crate::attestor_tls::AttestorTlsRelay>>,
}

impl HttpSandbox {
    pub fn new(
        base_url: impl Into<String>,
        attestor_public_url: impl Into<String>,
        extra_env: Vec<(String, String)>,
        public_ports: Vec<u16>,
        admin_signer: Option<AdminSigner>,
        provider_addr: Option<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            attestor_public_url: attestor_public_url.into(),
            extra_env,
            public_ports,
            admin_signer,
            provider_addr,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .expect("reqwest client build"),
            discovery: None,
            attestor_identity: None,
            attestor_tls: None,
        }
    }

    pub fn with_discovery(
        mut self,
        discovery: std::sync::Arc<crate::identity::SandboxDiscovery>,
    ) -> Self {
        self.discovery = Some(discovery);
        self
    }

    pub fn with_attestor_identity(
        mut self,
        identity: std::sync::Arc<crate::identity::AttestorDiscovery>,
    ) -> Self {
        self.attestor_identity = Some(identity);
        self
    }

    pub fn with_attestor_tls_relay(
        mut self,
        relay: std::sync::Arc<crate::attestor_tls::AttestorTlsRelay>,
    ) -> Self {
        self.attestor_tls = Some(relay);
        self
    }

    async fn connection(
        &self,
    ) -> anyhow::Result<std::sync::Arc<crate::identity::SandboxConnection>> {
        if let Some(discovery) = &self.discovery {
            return discovery.snapshot().await;
        }
        Ok(std::sync::Arc::new(crate::identity::SandboxConnection {
            provider: self
                .provider_addr
                .as_deref()
                .and_then(|s| s.parse().ok())
                .unwrap_or(Address::ZERO),
            base_url: self.base_url.clone(),
            registered_at: 0,
            expires_at: i64::MAX,
            http: self.http.clone(),
        }))
    }

    fn check_provider(
        &self,
        canonical: &CanonicalSignedMessage,
        connection: &crate::identity::SandboxConnection,
    ) -> anyhow::Result<()> {
        if self.discovery.is_some() {
            check_envelope_provider(canonical, connection.provider)?;
        }
        Ok(())
    }
}

/// With sandbox discovery, an owner envelope must name the discovered
/// provider (`canonical.provider`, GET /config `sandbox_provider_addr`);
/// every client that signs one (SDK, console, scripts) adds it.
fn check_envelope_provider(
    canonical: &CanonicalSignedMessage,
    provider: Address,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        canonical
            .provider
            .as_deref()
            .and_then(|s| s.parse::<Address>().ok())
            == Some(provider),
        ENVELOPE_TARGETS_ANOTHER_PROVIDER
    );
    Ok(())
}

/// Why an owner envelope is refused at the attestor itself: it names the
/// provider the owner signed for before, and that one moved.
pub const ENVELOPE_TARGETS_ANOTHER_PROVIDER: &str =
    "owner envelope targets another provider; refresh config and sign again";

/// The container key the provider certified for `seal_id` in a create
/// response: the provider returns the new sandbox with its env, which holds
/// the certificate it wrote (`SANDBOX_SEAL_ATTESTATION`, the private key is
/// stripped). The certificate's signature is checked at the first
/// `/provision`; here only its key is taken, so that provision can require
/// the container this create made.
pub(crate) fn created_container_pubkey(body: &str, seal_id: SealId) -> Option<Vec<u8>> {
    let response: serde_json::Value = serde_json::from_str(body).ok()?;
    let raw = response
        .get("env")?
        .get("SANDBOX_SEAL_ATTESTATION")?
        .as_str()?;
    let certificate: crate::image_attestation::Certificate = serde_json::from_str(raw).ok()?;
    let parsed = certificate.parse().ok()?;
    (parsed.seal_id == seal_id).then(|| parsed.pubkey.to_vec())
}

fn apply_boot_ticket(env: &mut serde_json::Map<String, serde_json::Value>, ticket: Option<&str>) {
    env.remove("SEAL_BOOT_TICKET");
    if let Some(ticket) = ticket {
        env.insert("SEAL_BOOT_TICKET".into(), ticket.into());
    }
}

/// The parts of a create body that both ways share, from the seller's own
/// payload: the seal id as sandbox's protocol slot, the public-port
/// allowlist, the environment this attestor hands containers (with the
/// owner's allow-list enforced) and the boot ticket. The account way adds
/// its own fields on top of this.
pub fn shared_create_body(
    payload: &serde_json::Value,
    seal_id: SealId,
    public_ports: &[u16],
    attestor_public_url: &str,
    extra_env: &[(String, String)],
    boot_ticket: Option<&str>,
) -> anyhow::Result<serde_json::Map<String, serde_json::Value>> {
    let mut body = payload.clone();
    let obj = body.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("sandbox create: canonical.payload must be a JSON object")
    })?;
    obj.insert(
        "seal_id".into(),
        serde_json::Value::String(hex::encode(seal_id.as_slice())),
    );
    apply_public_ports(obj, public_ports);
    apply_attestor_env(obj, attestor_public_url, extra_env)?;
    let env_obj = obj
        .get_mut("env")
        .and_then(serde_json::Value::as_object_mut)
        .expect("apply_attestor_env validated env");
    apply_boot_ticket(env_obj, boot_ticket);
    Ok(obj.clone())
}

impl HttpSandbox {
    fn admin_wallet_headers(
        signer: &AdminSigner,
        msg_bytes: &[u8],
    ) -> anyhow::Result<(String, String, String)> {
        let digest = eip191_digest(msg_bytes);
        let sk = SigningKey::from_bytes((&signer.priv_key).into())
            .map_err(|e| anyhow::anyhow!("admin signer: invalid priv key: {e}"))?;
        let (sig, rec_id): (Signature, RecoveryId) = sk
            .sign_prehash(&digest)
            .map_err(|e| anyhow::anyhow!("admin signer: sign_prehash: {e}"))?;
        let mut sig_65 = [0u8; 65];
        sig_65[..64].copy_from_slice(&sig.to_bytes());
        sig_65[64] = Into::<u8>::into(rec_id) + 27;
        Ok((
            base64::engine::general_purpose::STANDARD.encode(msg_bytes),
            format!("0x{}", hex::encode(sig_65)),
            format!("{:#x}", signer.address),
        ))
    }

    async fn app_lifecycle_call(
        &self,
        seal_id: SealId,
        sandbox_id: &str,
        verb: &str,
    ) -> anyhow::Result<()> {
        let Some(signer) = &self.admin_signer else {
            anyhow::bail!("sandbox {verb} as app requires an admin signer");
        };
        if sandbox_id.is_empty() {
            anyhow::bail!("sandbox {verb} as app: empty sandbox_id");
        }
        let connection = self.connection().await?;
        let nonce = {
            let mut buf = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut buf);
            hex::encode(buf)
        };
        let canonical = CanonicalSignedMessage {
            agentic_id: None,
            action: format!("POST:/api/sandbox/{sandbox_id}/{verb}"),
            body_sha256: Some(sha256_hex(&[])),
            expires_at: chrono::Utc::now().timestamp() + 240,
            nonce,
            payload: serde_json::Value::Object(Default::default()),
            provider: (connection.provider != Address::ZERO)
                .then(|| format!("{:#x}", connection.provider)),
            resource_id: sandbox_id.to_string(),
        };
        let msg_bytes = serde_json::to_vec(&canonical)
            .map_err(|e| anyhow::anyhow!("sandbox {verb} as app: serialize canonical: {e}"))?;
        let (signed_b64, sig_hex, addr_hex) = Self::admin_wallet_headers(signer, &msg_bytes)?;
        let url = format!(
            "{}/api/sandbox/{sandbox_id}/{verb}",
            connection.base_url.trim_end_matches('/'),
        );
        let op: &'static str = match verb {
            "start" => "sandbox start as app",
            "stop" => "sandbox stop as app",
            _ => "sandbox lifecycle as app",
        };
        let res = send_text_in_snapshot(&connection, op, RetryPolicy::Strict, || {
            answered_in_time(verb, connection.http.post(&url))
                .header("Content-Length", "0")
                .header("X-Wallet-Address", &addr_hex)
                .header("X-Signed-Message", &signed_b64)
                .header("X-Wallet-Signature", &sig_hex)
        })
        .await;
        if res.is_err() {
            if let Some(discovery) = &self.discovery {
                discovery.invalidate().await;
            }
        }
        let (status, body) = res?;
        if !status.is_success() {
            return Err(SandboxError::new(verb, status.as_u16(), body).into());
        }
        tracing::info!(?seal_id, %sandbox_id, %verb, "sandbox: app-identity lifecycle ok");
        Ok(())
    }
}

#[async_trait]
impl SandboxClient for HttpSandbox {
    async fn authenticated_service_identity(
        &self,
        _sandbox_id: &str,
    ) -> anyhow::Result<Option<crate::identity::SandboxServiceIdentity>> {
        let discovery = self.discovery.as_ref().ok_or_else(|| {
            anyhow::anyhow!("workload attestation requires authenticated sandbox discovery")
        })?;
        Ok(Some(discovery.service_identity().await?))
    }

    async fn attestor_tls_statement(
        &self,
        provider: Address,
    ) -> Result<alloy::primitives::Bytes, crate::attestor_tls::RelayError> {
        match &self.attestor_tls {
            Some(relay) => relay.statement(provider).await,
            None => Err(crate::attestor_tls::RelayError::Unavailable),
        }
    }
    async fn service_identity(&self) -> anyhow::Result<Option<(Address, String)>> {
        let snapshot = self.connection().await?;
        Ok(Some((snapshot.provider, snapshot.base_url.clone())))
    }
    async fn create(
        &self,
        seal_id: SealId,
        envelope: &SandboxEnvelope,
        boot_ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse> {
        // Sandbox's auth middleware only validates the three X- headers
        // against `signed_message_b64` — it does NOT cross-check that the
        // HTTP body matches `canonical.payload`. That lets us inherit the
        // user's payload (so their snapshot / sealed / inference key env flow
        // through) while injecting two attestor-controlled fields:
        //   - top-level `seal_id`: sandbox's protocol slot; sandbox signs
        //     this and delivers it to the container (sealed-state / identity
        //     channel), so the container never trusts user-supplied env.
        //   - `env.ATTESTOR_URL`: runtime config for the container —
        //     where to call `/provision` and `/status`. Not sensitive,
        //     fine to ride the plain env channel. Same for `extra_env`
        //     (chain / storage / contract config, incl. the ServeProof
        //     validator `VERIFIED_FEEDBACK_ADDR`) — see `apply_attestor_env`.
        // The container's TLS pins come from the provider-signed statement
        // sealed fetches through `GET /attestor-tls`, not from this env.
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.signed_message_b64.as_bytes())
            .map_err(|e| anyhow::anyhow!("sandbox create: base64 decode: {e}"))?;
        let canonical: CanonicalSignedMessage = parse_signed_object(&msg_bytes)
            .map_err(|e| anyhow::anyhow!("sandbox create: parse canonical JSON: {e}"))?;

        let body = shared_create_body(
            &canonical.payload,
            seal_id,
            &self.public_ports,
            &self.attestor_public_url,
            &self.extra_env,
            boot_ticket,
        )?;
        // Never start a container this attestor could no longer provision.
        if let Some(identity) = &self.attestor_identity {
            identity.snapshot().await?;
        }
        // The self-check can block; acquire the sandbox lease afterwards.
        let connection = self.connection().await?;
        self.check_provider(&canonical, &connection)?;

        let sig_hex = format!("0x{}", hex::encode(envelope.wallet_signature.as_ref()));
        let addr_hex = format!("{:#x}", envelope.wallet_address);

        // Per-request timeout override. The client default (30s) is fine
        // for lifecycle calls (start/stop are snappy), but `create` does
        // heavy lifting on Daytona's side (cold image pull, snapshot
        // restore, container scheduling) and routinely takes 30-60s.
        // 30s caused split-brain failures: reqwest gave up at the timeout,
        // the request returned "error sending request", but sandbox kept
        // going and the container actually came up — leaving an orphan
        // attestor doesn't know about. 120s is generous enough for a
        // cold pull while still bounding stuck calls.
        //
        // Strict retry: sandbox.create has server-side nonce dedup —
        // a retry after the server processed the original would produce
        // an orphan container. Only retry on connect-class errors (we're
        // sure the request never landed).
        let url = format!("{}/api/sandbox", connection.base_url.trim_end_matches('/'));
        let res = send_text_in_snapshot(&connection, "sandbox create", RetryPolicy::Strict, || {
            connection
                .http
                .post(&url)
                .timeout(std::time::Duration::from_secs(120))
                .header("Content-Type", "application/json")
                .header("X-Wallet-Address", &addr_hex)
                .header("X-Signed-Message", &envelope.signed_message_b64)
                .header("X-Wallet-Signature", &sig_hex)
                .json(&body)
        })
        .await;
        if res.is_err() {
            if let Some(discovery) = &self.discovery {
                discovery.invalidate().await;
            }
        }
        let (status, body) = res?;
        if !status.is_success() {
            return Err(SandboxError::new("create", status.as_u16(), body).into());
        }

        // Sandbox returns a rich object; we only need `id` (+ light metadata)
        // for later /start /stop envelopes. Unknown fields are ignored so
        // sandbox can evolve without breaking us.
        let mut parsed: SandboxCreateResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow::anyhow!("sandbox create: parse response: {e}"))?;
        parsed.container_pubkey = created_container_pubkey(&body, seal_id);
        tracing::info!(
            ?seal_id,
            sandbox_id = %parsed.id,
            state = ?parsed.state,
            certified_key = parsed.container_pubkey.is_some(),
            "sandbox: created"
        );
        Ok(parsed)
    }

    async fn start(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.lifecycle_call(seal_id, envelope, "start").await
    }

    async fn stop(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.lifecycle_call(seal_id, envelope, "stop").await
    }

    async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
        let Some(signer) = &self.admin_signer else {
            tracing::warn!(
                %sandbox_id,
                "sandbox admin_delete: no admin signer configured; cleanup remains pending"
            );
            anyhow::bail!("sandbox admin_delete requires an admin signer; cleanup must be retried");
        };
        if sandbox_id.is_empty() {
            anyhow::bail!("sandbox admin_delete: empty sandbox_id");
        }

        let connection = self.connection().await?;
        // Build canonical envelope. Sandbox doesn't verify `action`
        // on the admin force-delete path; we keep `"stop"` for
        // compatibility with the protocol the sandbox team specified.
        // `expires_at = now + 240s` leaves ~1min clock skew on top of
        // sandbox's 5min nonce-replay TTL.
        let nonce = {
            let mut buf = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut buf);
            hex::encode(buf)
        };
        let canonical = CanonicalSignedMessage {
            agentic_id: None,
            action: format!("DELETE:/api/sandbox/{sandbox_id}/force"),
            body_sha256: Some(sha256_hex(&[])),
            expires_at: chrono::Utc::now().timestamp() + 240,
            nonce,
            payload: serde_json::Value::Object(Default::default()),
            provider: (connection.provider != Address::ZERO)
                .then(|| format!("{:#x}", connection.provider)),
            resource_id: sandbox_id.to_string(),
        };
        let msg_bytes = serde_json::to_vec(&canonical)
            .map_err(|e| anyhow::anyhow!("sandbox admin_delete: serialize canonical: {e}"))?;
        let digest = eip191_digest(&msg_bytes);

        // EIP-191 sign with the attestor's stable app signer priv. v += 27 so
        // the recovered v matches the eth_sign convention sandbox
        // expects.
        let sk = SigningKey::from_bytes((&signer.priv_key).into())
            .map_err(|e| anyhow::anyhow!("admin_delete: invalid signer priv: {e}"))?;
        let (sig, rec_id): (Signature, RecoveryId) = sk
            .sign_prehash(&digest)
            .map_err(|e| anyhow::anyhow!("admin_delete: sign_prehash: {e}"))?;
        let mut sig_65 = [0u8; 65];
        sig_65[..64].copy_from_slice(&sig.to_bytes());
        sig_65[64] = Into::<u8>::into(rec_id) + 27;

        // Endpoint: `DELETE /api/sandbox/:id/force` — admin-only,
        // gated by sandbox's `isAdmin` middleware checking
        // the attestor application identity. The owner-only path is
        // `DELETE /api/sandbox/:id` (NO `/force` suffix); hitting that
        // by mistake returns `"forbidden"` from `withOwner`, which is
        // the bug we just fixed.
        let url = format!(
            "{}/api/sandbox/{}/force",
            connection.base_url.trim_end_matches('/'),
            sandbox_id,
        );
        let signed_b64 = base64::engine::general_purpose::STANDARD.encode(&msg_bytes);
        let sig_hex = format!("0x{}", hex::encode(sig_65));
        let addr_hex = format!("{:#x}", signer.address);

        // Idempotent retry: force-delete on a sandbox_id is idempotent
        // (already-deleted returns OK or a 4xx the caller handles).
        let res = send_text_in_snapshot(
            &connection,
            "sandbox admin_delete",
            RetryPolicy::Idempotent,
            || {
                connection
                    .http
                    .delete(&url)
                    .header("Content-Length", "0")
                    .header("X-Wallet-Address", &addr_hex)
                    .header("X-Signed-Message", &signed_b64)
                    .header("X-Wallet-Signature", &sig_hex)
            },
        )
        .await;
        if res.is_err() {
            if let Some(discovery) = &self.discovery {
                discovery.invalidate().await;
            }
        }
        let (status, body) = res?;
        if !status.is_success() && status != reqwest::StatusCode::NOT_FOUND {
            return Err(SandboxError::new("admin_delete", status.as_u16(), body).into());
        }
        tracing::info!(%sandbox_id, signer = %addr_hex, "sandbox: admin force-delete ok");
        Ok(())
    }

    async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        let Some(signer) = &self.admin_signer else {
            anyhow::bail!("get_sandbox requires admin signer to be configured");
        };
        if sandbox_id.is_empty() {
            anyhow::bail!("get_sandbox: empty sandbox_id");
        }

        let connection = self.connection().await?;
        // GET /api/sandbox/:id is `withOwnerOrAdmin`-gated. We sign the
        // standard CanonicalSignedMessage with the admin signer; the
        // sandbox auth middleware verifies the three X-Wallet-* headers
        // independently of the HTTP method. `action`/`payload` are not
        // checked on admin paths but we fill plausible values for audit.
        let nonce = {
            let mut buf = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut buf);
            hex::encode(buf)
        };
        let canonical = CanonicalSignedMessage {
            agentic_id: None,
            action: format!("GET:/api/sandbox/{sandbox_id}"),
            body_sha256: Some(sha256_hex(&[])),
            expires_at: chrono::Utc::now().timestamp() + 240,
            nonce,
            payload: serde_json::Value::Object(Default::default()),
            provider: (connection.provider != Address::ZERO)
                .then(|| format!("{:#x}", connection.provider)),
            resource_id: sandbox_id.to_string(),
        };
        let msg_bytes = serde_json::to_vec(&canonical)
            .map_err(|e| anyhow::anyhow!("get_sandbox: serialize canonical: {e}"))?;
        let digest = eip191_digest(&msg_bytes);

        let sk = SigningKey::from_bytes((&signer.priv_key).into())
            .map_err(|e| anyhow::anyhow!("get_sandbox: invalid signer priv: {e}"))?;
        let (sig, rec_id): (Signature, RecoveryId) = sk
            .sign_prehash(&digest)
            .map_err(|e| anyhow::anyhow!("get_sandbox: sign_prehash: {e}"))?;
        let mut sig_65 = [0u8; 65];
        sig_65[..64].copy_from_slice(&sig.to_bytes());
        sig_65[64] = Into::<u8>::into(rec_id) + 27;

        let url = format!(
            "{}/api/sandbox/{}",
            connection.base_url.trim_end_matches('/'),
            sandbox_id,
        );
        let signed_b64 = base64::engine::general_purpose::STANDARD.encode(&msg_bytes);
        let sig_hex = format!("0x{}", hex::encode(sig_65));
        let addr_hex = format!("{:#x}", signer.address);

        let res = send_text_in_snapshot(
            &connection,
            "sandbox get_sandbox",
            RetryPolicy::Idempotent,
            || {
                connection
                    .http
                    .get(&url)
                    .header("X-Wallet-Address", &addr_hex)
                    .header("X-Signed-Message", &signed_b64)
                    .header("X-Wallet-Signature", &sig_hex)
            },
        )
        .await;
        if res.is_err() {
            if let Some(discovery) = &self.discovery {
                discovery.invalidate().await;
            }
        }
        let (status, body) = res?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(SandboxError::new("get_sandbox", status.as_u16(), body).into());
        }
        let info: SandboxInfo = serde_json::from_str(&body)
            .map_err(|e| anyhow::anyhow!("get_sandbox: parse response: {e}"))?;
        Ok(Some(info))
    }

    async fn grant_lookup(
        &self,
        owner: Address,
        grantee: Address,
    ) -> anyhow::Result<Option<SandboxGrant>> {
        let connection = self.connection().await?;
        let url = format!(
            "{}/api/grants/{owner:#x}/{grantee:#x}",
            connection.base_url.trim_end_matches('/'),
        );
        let res = send_text_in_snapshot(&connection, "sandbox grant_lookup", RetryPolicy::Idempotent, || {
            connection.http.get(&url)
        })
        .await;
        if res.is_err() {
            if let Some(discovery) = &self.discovery {
                discovery.invalidate().await;
            }
        }
        let (status, body) = res?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(SandboxError::new("grant_lookup", status.as_u16(), body).into());
        }
        let grant: SandboxGrant = serde_json::from_str(&body)
            .map_err(|e| anyhow::anyhow!("sandbox grant_lookup: parse response: {e}"))?;
        Ok(Some(grant))
    }

    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.signed_message_b64.as_bytes())
            .map_err(|e| anyhow::anyhow!("sandbox relay_grant: base64 decode: {e}"))?;
        let canonical: CanonicalSignedMessage = parse_signed_object(&msg_bytes)
            .map_err(|e| anyhow::anyhow!("sandbox relay_grant: parse canonical: {e}"))?;
        let connection = self.connection().await?;
        let sig_hex = format!("0x{}", hex::encode(envelope.wallet_signature.as_ref()));
        let addr_hex = format!("{:#x}", envelope.wallet_address);
        let url = if revoke {
            format!(
                "{}/api/grants/{}",
                connection.base_url.trim_end_matches('/'),
                canonical.resource_id,
            )
        } else {
            format!("{}/api/grants", connection.base_url.trim_end_matches('/'))
        };
        let op: &'static str = if revoke {
            "sandbox grant revoke"
        } else {
            "sandbox grant"
        };
        let res = if revoke {
            send_text_in_snapshot(&connection, op, RetryPolicy::Strict, || {
                connection
                    .http
                    .delete(&url)
                    .header("Content-Length", "0")
                    .header("X-Wallet-Address", &addr_hex)
                    .header("X-Signed-Message", &envelope.signed_message_b64)
                    .header("X-Wallet-Signature", &sig_hex)
            })
            .await
        } else {
            let body = body.unwrap_or_default().to_string();
            let http = connection.http.clone();
            let signed = envelope.signed_message_b64.clone();
            send_text_in_snapshot(&connection, op, RetryPolicy::Strict, move || {
                http.post(&url)
                    .header("Content-Type", "application/json")
                    .header("X-Wallet-Address", &addr_hex)
                    .header("X-Signed-Message", &signed)
                    .header("X-Wallet-Signature", &sig_hex)
                    .body(body.clone())
            })
            .await
        };
        if res.is_err() {
            if let Some(discovery) = &self.discovery {
                discovery.invalidate().await;
            }
        }
        let (status, body) = res?;
        Ok((status.as_u16(), body))
    }

    async fn start_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.app_lifecycle_call(seal_id, sandbox_id, "start").await
    }

    async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.app_lifecycle_call(seal_id, sandbox_id, "stop").await
    }
}

impl HttpSandbox {
    /// Shared body for `start` and `stop` — both use
    /// `POST /api/sandbox/:id/<verb>` with empty body + 3 X- headers; the
    /// only difference is the verb in the path. Sandbox-id is read from
    /// the envelope's `canonical.resource_id` field (owner signs it
    /// committing to a specific sandbox).
    async fn lifecycle_call(
        &self,
        seal_id: SealId,
        envelope: &SandboxEnvelope,
        verb: &str,
    ) -> anyhow::Result<()> {
        let refused = |message: String| -> anyhow::Error {
            SandboxError {
                op: verb.to_string(),
                status: None,
                message,
            }
            .into()
        };
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.signed_message_b64.as_bytes())
            .map_err(|e| refused(format!("base64 decode: {e}")))?;
        let canonical: CanonicalSignedMessage = parse_signed_object(&msg_bytes)
            .map_err(|e| refused(format!("parse canonical JSON: {e}")))?;
        let connection = self.connection().await?;
        self.check_provider(&canonical, &connection)
            .map_err(|e| refused(e.to_string()))?;
        if canonical.resource_id.is_empty() {
            return Err(refused(
                "envelope.resource_id (sandbox_id) must be non-empty".into(),
            ));
        }
        if canonical.action != verb {
            return Err(refused(format!(
                "envelope.action mismatch — got {:?}, want {:?}",
                canonical.action, verb
            )));
        }

        let url = format!(
            "{}/api/sandbox/{}/{}",
            connection.base_url.trim_end_matches('/'),
            canonical.resource_id,
            verb
        );
        let sig_hex = format!("0x{}", hex::encode(envelope.wallet_signature.as_ref()));
        let addr_hex = format!("{:#x}", envelope.wallet_address);

        // Strict retry: the provider consumes the envelope nonce in its auth
        // middleware before handling the request, so a resend of a request
        // that reached it can only be refused. Retry only when it never left.
        let op: &'static str = match verb {
            "start" => "sandbox start",
            "stop" => "sandbox stop",
            _ => "sandbox lifecycle",
        };
        let res = send_text_in_snapshot(&connection, op, RetryPolicy::Strict, || {
            answered_in_time(verb, connection.http.post(&url))
                .header("Content-Length", "0")
                .header("X-Wallet-Address", &addr_hex)
                .header("X-Signed-Message", &envelope.signed_message_b64)
                .header("X-Wallet-Signature", &sig_hex)
        })
        .await;
        if res.is_err() {
            if let Some(discovery) = &self.discovery {
                discovery.invalidate().await;
            }
        }
        let (status, body) = res?;
        if !status.is_success() {
            return Err(SandboxError::new(verb, status.as_u16(), body).into());
        }
        tracing::info!(?seal_id, sandbox_id = %canonical.resource_id, %verb, "sandbox: lifecycle ok");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_envelopes_must_name_the_discovered_provider() {
        let provider = Address::repeat_byte(0x11);
        let parse = |json: &str| serde_json::from_str::<CanonicalSignedMessage>(json).unwrap();
        // The byte layout the console's signSandboxEnvelope and the SDK's
        // signEnvelope produce: `provider` between payload and resource_id,
        // as /config prints it (lower case).
        let bound = parse(
            r#"{"action":"create","expires_at":1700000180,"nonce":"0011","payload":{"snapshot":"0g-sealed","sealed":true,"env":{}},"provider":"0x1111111111111111111111111111111111111111","resource_id":""}"#,
        );
        check_envelope_provider(&bound, provider).unwrap();
        // The legacy layout, without the binding, is refused.
        let unbound = parse(
            r#"{"action":"create","expires_at":1700000180,"nonce":"0011","payload":{},"resource_id":""}"#,
        );
        let error = check_envelope_provider(&unbound, provider).unwrap_err();
        assert!(
            error.to_string().contains("targets another provider"),
            "{error:#}"
        );
        // Another provider is refused too.
        let other = parse(
            r#"{"action":"start","expires_at":1700000180,"nonce":"0011","payload":{},"provider":"0x2222222222222222222222222222222222222222","resource_id":"sb-1"}"#,
        );
        assert!(check_envelope_provider(&other, provider).is_err());
    }

    #[test]
    fn create_response_yields_the_certified_container_key_for_this_seal() {
        let provider = alloy::signers::local::PrivateKeySigner::from_bytes(
            &alloy::primitives::B256::repeat_byte(0x55),
        )
        .unwrap();
        let identity = crate::identity::SandboxServiceIdentity {
            provider: provider.address(),
            chain_id: 16602,
            registry_address: Address::repeat_byte(0x11),
            app_id: "sandbox-test".into(),
            registered_at: 100,
            expires_at: i64::MAX,
        };
        let seal = SealId::repeat_byte(0xaa);
        let key = [0x02; 33];
        let certificate = crate::mocks::signed_certificate(
            &provider,
            &identity,
            seal,
            &key,
            alloy::primitives::B256::repeat_byte(0x11),
            1_700_000_000,
        );
        let body = |env: serde_json::Value| {
            serde_json::json!({"id": "sb-1", "state": "started", "env": env}).to_string()
        };
        let attested = body(serde_json::json!({
            "SANDBOX_SEAL_ATTESTATION": serde_json::to_string(&certificate).unwrap(),
            "ATTESTOR_URL": "https://attestor.example",
        }));
        assert_eq!(
            created_container_pubkey(&attested, seal).as_deref(),
            Some(&key[..])
        );
        // Another seal's certificate, none, or a malformed one: no key.
        assert_eq!(
            created_container_pubkey(&attested, SealId::repeat_byte(0xbb)),
            None
        );
        assert_eq!(
            created_container_pubkey(&body(serde_json::json!({})), seal),
            None
        );
        assert_eq!(
            created_container_pubkey(
                &body(serde_json::json!({"SANDBOX_SEAL_ATTESTATION": "{}"})),
                seal
            ),
            None
        );
        assert_eq!(created_container_pubkey(r#"{"id":"sb-1"}"#, seal), None);
    }

    struct LeaseDns {
        expires_at: chrono::DateTime<chrono::Utc>,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
        late_attempts: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl reqwest::dns::Resolve for LeaseDns {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            use std::sync::atomic::Ordering;
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let now = chrono::Utc::now();
            if now >= self.expires_at {
                self.late_attempts.fetch_add(1, Ordering::SeqCst);
            }
            let delay = (self.expires_at - now).to_std().unwrap_or_default()
                + std::time::Duration::from_millis(50);
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Err(
                    std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "test DNS failure")
                        .into(),
                )
            })
        }
    }

    #[tokio::test]
    async fn snapshot_deadline_cancels_connect_before_an_expired_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = Arc::new(AtomicUsize::new(0));
        let late_attempts = Arc::new(AtomicUsize::new(0));
        let expires_at = chrono::Utc::now().timestamp() + 2;
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(LeaseDns {
                expires_at: chrono::DateTime::from_timestamp(expires_at, 0).unwrap(),
                attempts: attempts.clone(),
                late_attempts: late_attempts.clone(),
            }))
            .build()
            .unwrap();
        let connection = crate::identity::SandboxConnection {
            provider: Address::repeat_byte(1),
            base_url: "http://lease.invalid".into(),
            registered_at: 1,
            expires_at,
            http,
        };
        let error =
            send_text_in_snapshot(&connection, "test lease", RetryPolicy::Idempotent, || {
                connection.http.get(&connection.base_url)
            })
            .await
            .unwrap_err();
        assert_eq!(
            late_attempts.load(Ordering::SeqCst),
            0,
            "retried after the snapshot expired"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "the lease should cancel the first connect attempt"
        );
        assert!(error.to_string().contains("snapshot expired"), "{error:#}");
    }

    #[tokio::test]
    async fn snapshot_deadline_rejects_expired_snapshot_without_starting_a_request() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);
        let connection = crate::identity::SandboxConnection {
            provider: Address::repeat_byte(1),
            base_url: "http://lease.invalid".into(),
            registered_at: 1,
            expires_at: chrono::Utc::now().timestamp() - 1,
            http: reqwest::Client::new(),
        };
        let error =
            send_text_in_snapshot(&connection, "test lease", RetryPolicy::Idempotent, || {
                attempts.fetch_add(1, Ordering::SeqCst);
                connection.http.get(&connection.base_url)
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("snapshot expired"), "{error:#}");
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_sent_create_completes_after_the_snapshot_lease_expires() {
        // The provider finishes a create it received even if the attestor
        // goes away; cutting the request off at the lease would leave a
        // sandbox no record names.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // At least a second ahead, so the create is sent before the lease
        // ends even with other tests running alongside; the server answers
        // only after it.
        let expires_at = chrono::Utc::now().timestamp() + 2;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            let past_lease = chrono::DateTime::from_timestamp(expires_at, 0).unwrap()
                + chrono::Duration::milliseconds(500);
            tokio::time::sleep((past_lease - chrono::Utc::now()).to_std().unwrap()).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"id\":\"sb-1\"}")
                .await
                .unwrap();
        });
        let connection = crate::identity::SandboxConnection {
            provider: Address::repeat_byte(1),
            base_url: format!("http://{address}"),
            registered_at: 1,
            expires_at,
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap(),
        };
        let (status, body) =
            send_text_in_snapshot(&connection, "create", RetryPolicy::Strict, || {
                connection.http.post(&connection.base_url)
            })
            .await
            .expect("a create already sent runs to its own timeout");
        assert!(chrono::Utc::now().timestamp() >= expires_at);
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(body, r#"{"id":"sb-1"}"#);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn snapshot_deadline_includes_response_body_without_retrying_a_processed_create() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (headers_sent, received_headers) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let _ = headers_sent.send(());
            std::future::pending::<()>().await;
        });
        let connection = crate::identity::SandboxConnection {
            provider: Address::repeat_byte(1),
            base_url: format!("http://{address}"),
            registered_at: 1,
            expires_at: chrono::Utc::now().timestamp() + 2,
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(4))
                .build()
                .unwrap(),
        };
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let result = send_text_in_snapshot(&connection, "create", RetryPolicy::Strict, || {
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            connection.http.post(&connection.base_url)
        })
        .await;
        server.abort();
        received_headers
            .await
            .expect("the provider must have returned success headers");
        // The lease (2 s) does not cut the create off; the request's own
        // timeout (4 s) ends the body read.
        let error = result.unwrap_err();
        assert!(!error.to_string().contains("snapshot expired"), "{error:#}");
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a possibly processed create must never be resent after a body failure"
        );
    }

    #[tokio::test]
    async fn lifecycle_call_does_not_resend_after_a_server_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let server = {
            let requests = requests.clone();
            tokio::spawn(async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = vec![0u8; 4096];
                    let _ = socket.read(&mut request).await.unwrap();
                    requests.fetch_add(1, Ordering::SeqCst);
                    socket
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy")
                        .await
                        .unwrap();
                }
            })
        };
        let mut sandbox = HttpSandbox::new(
            format!("http://{address}"),
            "http://attestor.test",
            Vec::new(),
            Vec::new(),
            None,
            None,
        );
        sandbox.http = reqwest::Client::builder().no_proxy().build().unwrap();
        let canonical = CanonicalSignedMessage {
            agentic_id: None,
            action: "start".into(),
            body_sha256: None,
            expires_at: 9_999_999_999,
            nonce: "0123456789abcdef0123456789abcdef".into(),
            payload: serde_json::json!({}),
            provider: None,
            resource_id: "sb-1".into(),
        };
        let envelope = SandboxEnvelope {
            wallet_address: Address::repeat_byte(7),
            signed_message_b64: base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(&canonical).unwrap()),
            wallet_signature: Bytes::from(vec![0u8; 65]),
        };

        let error = sandbox
            .start(alloy::primitives::B256::ZERO, &envelope)
            .await
            .unwrap_err();
        server.abort();

        let refusal = error.downcast_ref::<SandboxError>().expect("SandboxError");
        assert_eq!(refusal.status, Some(503));
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_start_is_given_the_time_the_provider_may_take_for_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut request = vec![0u8; 8192];
                    let _ = socket.read(&mut request).await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                        .await;
                });
            }
        });
        let mut sandbox = HttpSandbox::new(
            format!("http://{address}"),
            "http://attestor.test",
            Vec::new(),
            Vec::new(),
            Some(AdminSigner::from_priv([0x77; 32]).unwrap()),
            Some(format!("{:#x}", Address::repeat_byte(0x33))),
        );
        sandbox.http = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(200))
            .build()
            .unwrap();
        let signed = |action: &str| {
            let canonical = CanonicalSignedMessage {
                agentic_id: None,
                action: action.into(),
                body_sha256: None,
                expires_at: 9_999_999_999,
                nonce: "0123456789abcdef0123456789abcdef".into(),
                payload: serde_json::json!({}),
                provider: Some(format!("{:#x}", Address::repeat_byte(0x33))),
                resource_id: "sb-1".into(),
            };
            SandboxEnvelope {
                wallet_address: Address::repeat_byte(7),
                signed_message_b64: base64::engine::general_purpose::STANDARD
                    .encode(serde_json::to_vec(&canonical).unwrap()),
                wallet_signature: Bytes::from(vec![0u8; 65]),
            }
        };
        let seal = SealId::repeat_byte(0xaa);
        sandbox.start(seal, &signed("start")).await.expect("the owner's start");
        sandbox.start_as_app(seal, "sb-1").await.expect("the attestor's start");
        assert!(sandbox.stop(seal, &signed("stop")).await.is_err());
        assert!(sandbox.stop_as_app(seal, "sb-1").await.is_err());
        server.abort();
    }

    #[test]
    fn attestor_url_is_normalized_and_never_from_the_payload() {
        let mut obj = serde_json::json!({"env": {"ATTESTOR_URL": "http://attacker"}});
        let err = apply_attestor_env(
            obj.as_object_mut().unwrap(),
            "https://attestor.example/",
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("\"ATTESTOR_URL\""), "{err}");
        assert_eq!(
            obj["env"]["ATTESTOR_URL"], "http://attacker",
            "nothing written"
        );

        let mut obj = serde_json::json!({"env": {}});
        apply_attestor_env(
            obj.as_object_mut().unwrap(),
            "https://attestor.example/",
            &[],
        )
        .unwrap();
        assert_eq!(obj["env"]["ATTESTOR_URL"], "https://attestor.example");
    }
    use crate::crypto::RealCrypto;
    use alloy::primitives::{Address, Bytes};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
    use std::sync::Arc;

    #[test]
    fn eip191_digest_matches_known_vector() {
        // Known-good: message "hello" → digest comes from:
        //   prefix = "\x19Ethereum Signed Message:\n5"
        //   keccak256(prefix || "hello")
        // Computed with ethers.js — if this ever drifts, the Go signer and
        // our verifier will no longer agree.
        let digest = eip191_digest(b"hello");
        assert_eq!(
            hex::encode(digest),
            "50b2c43fd39106bafbba0da34fc430e1f91e3c96ea2acee2bc34119f92b37750"
        );
    }

    // ── Round-trip helpers ─────────────────────────────────────────────
    // Build a deterministic signing key and its ethereum address.
    fn test_keypair() -> (SigningKey, Address) {
        // Fixed bytes so failures reproduce across runs.
        let priv_bytes = [
            0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3, 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38,
            0xff, 0x94, 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc, 0xae, 0x78, 0x4d, 0x7b,
            0xf4, 0xf2, 0xff, 0x80,
        ];
        let sk = SigningKey::from_bytes((&priv_bytes).into()).unwrap();
        let vk = sk.verifying_key();
        let uncompressed = vk.to_encoded_point(false);
        let hash = keccak256(&uncompressed.as_bytes()[1..]);
        let mut addr_bytes = [0u8; 20];
        addr_bytes.copy_from_slice(&hash[12..]);
        (sk, Address::from(addr_bytes))
    }

    // Sign canonical JSON with EIP-191 and return a 65-byte rsv sig (V+=27).
    fn sign_eip191(sk: &SigningKey, canonical_json: &[u8]) -> [u8; 65] {
        let digest = eip191_digest(canonical_json);
        let (sig, rec_id): (k256::ecdsa::Signature, k256::ecdsa::RecoveryId) =
            sk.sign_prehash(&digest).unwrap();
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = Into::<u8>::into(rec_id) + 27;
        out
    }

    fn make_envelope(sk: &SigningKey, addr: Address) -> (SandboxEnvelope, CanonicalSignedMessage) {
        let canonical = CanonicalSignedMessage {
            agentic_id: None,
            action: "create".to_string(),
            body_sha256: None,
            expires_at: 9_999_999_999,
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            payload: serde_json::json!({
                "snapshot": "0g-test-sealed",
                "sealed":   true,
                "env":      { "K": "V" },
            }),
            provider: None,
            resource_id: "".to_string(),
        };
        let msg_bytes = serde_json::to_vec(&canonical).unwrap();
        let sig = sign_eip191(sk, &msg_bytes);
        let envelope = SandboxEnvelope {
            wallet_address: addr,
            signed_message_b64: base64::engine::general_purpose::STANDARD.encode(&msg_bytes),
            wallet_signature: Bytes::from(sig.to_vec()),
        };
        (envelope, canonical)
    }

    fn crypto_for_tests() -> RealCrypto {
        RealCrypto::new_for_test([0u8; 32])
    }

    #[test]
    fn apply_public_ports_injects_when_configured() {
        let mut obj = serde_json::Map::new();
        obj.insert("snapshot".into(), serde_json::json!("img"));
        apply_public_ports(&mut obj, &[8080, 3000]);
        assert_eq!(
            obj.get("publicPorts"),
            Some(&serde_json::json!([8080, 3000]))
        );
    }

    #[test]
    fn apply_public_ports_noop_when_empty() {
        // Empty config → field omitted → all-ports-public (today's behavior,
        // and the only shape a stock-Daytona provider won't 502 on).
        let mut obj = serde_json::Map::new();
        apply_public_ports(&mut obj, &[]);
        assert!(!obj.contains_key("publicPorts"));
    }

    #[test]
    fn apply_public_ports_preserves_explicit_payload() {
        // A deployer who signed their own publicPorts wins over the attestor
        // default — we never overwrite it.
        let mut obj = serde_json::Map::new();
        obj.insert("publicPorts".into(), serde_json::json!([9090]));
        apply_public_ports(&mut obj, &[8080]);
        assert_eq!(obj.get("publicPorts"), Some(&serde_json::json!([9090])));
    }

    #[test]
    fn attestor_env_is_written_beside_the_owner_key_including_blank() {
        // The attestor's own values are written even when EMPTY, which is
        // what the worker injects for VERIFIED_FEEDBACK_ADDR when the
        // attestor has none configured (sealed then emits no X-Agent-Proof).
        let mut obj = serde_json::json!({
            "snapshot": "img",
            "env": { "API_KEY": "sk-owner" },
        });
        let extra = vec![
            ("AGENTIC_ID_ADDR".to_string(), "0xa9".to_string()),
            ("VERIFIED_FEEDBACK_ADDR".to_string(), String::new()),
        ];
        apply_attestor_env(obj.as_object_mut().unwrap(), "http://attestor", &extra).unwrap();
        let env = &obj["env"];
        assert_eq!(env["ATTESTOR_URL"], "http://attestor");
        assert_eq!(env["AGENTIC_ID_ADDR"], "0xa9");
        assert_eq!(env["VERIFIED_FEEDBACK_ADDR"], "", "blank is still written");
        // The owner's key passes through untouched.
        assert_eq!(env["API_KEY"], "sk-owner");

        // A configured value is written likewise.
        let mut obj = serde_json::json!({ "env": { "API_KEY": "sk-owner" } });
        let extra = vec![(
            "VERIFIED_FEEDBACK_ADDR".to_string(),
            "0x00000000000000000000000000000000000000b7".to_string(),
        )];
        apply_attestor_env(obj.as_object_mut().unwrap(), "http://attestor", &extra).unwrap();
        assert_eq!(
            obj["env"]["VERIFIED_FEEDBACK_ADDR"],
            "0x00000000000000000000000000000000000000b7"
        );
    }

    #[test]
    fn attestor_env_accepts_only_the_owner_key_variables() {
        // The attestor's own keys, '='-bearing keys (which would reach the
        // runtime as a duplicate of an attestor-owned variable), and every
        // variable sealed's own process would read are refused, before
        // anything is written.
        for key in [
            "ATTESTOR_URL",
            "SEAL_BOOT_TICKET",
            "AGENTIC_ID_ADDR",
            "VERIFIED_FEEDBACK_ADDR",
            "CHAIN_RPC_URL=https://rpc.example/?x",
            "API_KEY=x",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "TZ",
            "GODEBUG",
            "DAYTONA_SANDBOX_ID",
            "AGENT_FRAMEWORK",
            "ATTESTOR_ALLOW_UNPINNED_DEV",
            "SANDBOX_SEAL_KEY",
            "SEAL_OWNER_THINKING",
            "api_key",
            "API_KEY ",
            "",
            "A\nB",
        ] {
            let mut obj = serde_json::json!({ "env": { "API_KEY": "sk", key: "v" } });
            let err = apply_attestor_env(obj.as_object_mut().unwrap(), "http://attestor", &[])
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("may carry only API_KEY and SEAL_SECRET_ENV"),
                "{key:?}: {err}"
            );
            assert_eq!(
                obj["env"].as_object().unwrap().len(),
                2,
                "{key:?}: nothing written"
            );
        }
        // A long key is named only by its first 64 characters.
        let long = "X".repeat(4096);
        let mut obj = serde_json::json!({ "env": { long.as_str(): "" } });
        let err =
            apply_attestor_env(obj.as_object_mut().unwrap(), "http://attestor", &[]).unwrap_err();
        assert!(err.to_string().len() < 200, "{err}");
        for env in [
            serde_json::json!({}),
            serde_json::json!({ "API_KEY": "sk" }),
            serde_json::json!({ "SEAL_SECRET_ENV": "c2VhbGVk" }),
            serde_json::json!({ "API_KEY": "sk", "SEAL_SECRET_ENV": "c2VhbGVk" }),
        ] {
            let mut obj = serde_json::json!({ "env": env });
            apply_attestor_env(obj.as_object_mut().unwrap(), "http://attestor", &[]).unwrap();
        }
    }

    #[test]
    fn check_owner_env_applies_the_create_rule_to_a_signed_payload() {
        // What the routes run on the envelope before queueing work: the same
        // allowlist apply_attestor_env enforces at the create.
        for payload in [
            serde_json::json!({ "snapshot": "img" }),
            serde_json::json!({ "env": {} }),
            serde_json::json!({ "env": { "API_KEY": "sk" } }),
            serde_json::json!({ "env": { "SEAL_SECRET_ENV": "c2VhbGVk" } }),
        ] {
            check_owner_env(&payload).unwrap();
        }
        for key in [
            "HTTPS_PROXY",
            "SSL_CERT_FILE",
            "BASH_ENV",
            "DAYTONA_SANDBOX_ID",
            "ATTESTOR_URL",
        ] {
            let err = check_owner_env(&serde_json::json!({ "env": { "API_KEY": "sk", key: "v" } }))
                .unwrap_err();
            assert!(
                err.contains("may carry only API_KEY and SEAL_SECRET_ENV") && err.contains(key),
                "{key}: {err}"
            );
        }
        for env in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!("API_KEY=x"),
        ] {
            let err = check_owner_env(&serde_json::json!({ "env": env })).unwrap_err();
            assert!(err.contains("must be a JSON object"), "{err}");
        }
    }

    #[test]
    fn attestor_env_creates_env_object_and_rejects_non_object() {
        let mut obj = serde_json::Map::new();
        let extra = vec![("VERIFIED_FEEDBACK_ADDR".to_string(), String::new())];
        apply_attestor_env(&mut obj, "http://attestor", &extra).unwrap();
        assert_eq!(obj["env"]["ATTESTOR_URL"], "http://attestor");
        assert_eq!(obj["env"]["VERIFIED_FEEDBACK_ADDR"], "");

        let mut obj = serde_json::Map::new();
        obj.insert("env".into(), serde_json::json!("K=V"));
        let err = apply_attestor_env(&mut obj, "http://attestor", &extra).unwrap_err();
        assert!(
            err.to_string().contains("env must be a JSON object"),
            "got: {err}"
        );
    }

    #[test]
    fn a_formfeed_is_not_the_start_of_a_signed_object() {
        let bytes = b"\x0c{\"action\":\"stop\",\"ts\":1}";
        let err = parse_signed_object::<serde_json::Value>(bytes)
            .err()
            .expect("the first-byte check refuses the form feed itself");
        assert!(
            err.to_string().contains("a signed message is a JSON object"),
            "the refusal must come from the first-byte check, got {err}"
        );
    }

    #[test]
    fn verify_envelope_roundtrip() {
        let (sk, addr) = test_keypair();
        let (envelope, expected) = make_envelope(&sk, addr);
        let crypto = crypto_for_tests();
        let got = verify_envelope(&envelope, &crypto).expect("verify should succeed");
        assert_eq!(got.action, expected.action);
        assert_eq!(got.expires_at, expected.expires_at);
        assert_eq!(got.nonce, expected.nonce);
        assert_eq!(got.resource_id, expected.resource_id);
        assert_eq!(got.payload, expected.payload);
    }

    #[test]
    fn verify_envelope_rejects_wrong_declared_address() {
        let (sk, _addr) = test_keypair();
        let (mut envelope, _) = make_envelope(&sk, Address::ZERO); // declare wrong addr
                                                                   // The canonical bytes + signature are still from `sk`, but the
                                                                   // envelope claims Address::ZERO signed it. Signer-mismatch path.
        envelope.wallet_address = Address::ZERO;
        let crypto = crypto_for_tests();
        let err = verify_envelope(&envelope, &crypto).unwrap_err().to_string();
        assert!(err.contains("signer mismatch"), "got: {err}");
    }

    #[test]
    fn verify_envelope_rejects_tampered_signature() {
        let (sk, addr) = test_keypair();
        let (mut envelope, _) = make_envelope(&sk, addr);
        // Flip the first byte of the signature; recover will return a
        // different address → mismatch.
        let mut bytes = envelope.wallet_signature.to_vec();
        bytes[0] ^= 0x01;
        envelope.wallet_signature = Bytes::from(bytes);
        let crypto = crypto_for_tests();
        let err = verify_envelope(&envelope, &crypto).unwrap_err().to_string();
        // Either "signer mismatch" (recover yielded a different addr) or
        // "recover failed" (the tweaked sig was malformed) is acceptable.
        assert!(
            err.contains("signer mismatch") || err.contains("recover"),
            "got: {err}"
        );
    }

    #[test]
    fn verify_envelope_rejects_bad_base64() {
        let (sk, addr) = test_keypair();
        let (mut envelope, _) = make_envelope(&sk, addr);
        envelope.signed_message_b64 = "not!!base64!!at!!all".to_string();
        let crypto = crypto_for_tests();
        let err = verify_envelope(&envelope, &crypto).unwrap_err().to_string();
        assert!(err.contains("base64"), "got: {err}");
    }

    // Live smoke against a real sandbox lives in
    //   `attestor/scripts/test-sandbox-live.sh`
    // which drives the `sandbox_smoke` example with a funded signer key —
    // it's a manual/ops tool, not a cargo test (requires network + gas).

    // ── AdminSigner ───────────────────────────────────────────────────
    //
    // Pin the address-derivation path (priv → uncompressed pub →
    // keccak256 → last 20 bytes). Any drift here means our admin
    // X-Wallet-Address header would NOT match what sandbox derives
    // from `recover(eip191_digest, signature)`, so admin_stop would
    // 401 on every call.

    #[test]
    fn admin_signer_address_matches_keypair_derivation() {
        let (sk, expected_addr) = test_keypair();
        let priv_bytes: [u8; 32] = sk.to_bytes().into();
        let signer = AdminSigner::from_priv(priv_bytes).expect("valid priv");
        assert_eq!(signer.address, expected_addr);
    }

    #[test]
    fn admin_signer_envelope_recovers_to_address() {
        // Round-trip: build the exact envelope shape `admin_stop` ships,
        // then run it through the same `verify_envelope` path the
        // sandbox would use. If recovery yields the AdminSigner's
        // declared address, sandbox-side ADMIN_ADDRESSES check passes.
        let (sk, addr) = test_keypair();
        let priv_bytes: [u8; 32] = sk.to_bytes().into();
        let signer = AdminSigner::from_priv(priv_bytes).unwrap();

        let canonical = CanonicalSignedMessage {
            agentic_id: None,
            action: "POST:/api/sandbox/sb-orphan-xyz/stop".into(),
            body_sha256: Some(sha256_hex(&[])),
            expires_at: 9_999_999_999,
            nonce: "deadbeefcafebabedeadbeefcafebabe".into(),
            payload: serde_json::Value::Object(Default::default()),
            provider: None,
            resource_id: "sb-orphan-xyz".into(),
        };
        let msg_bytes = serde_json::to_vec(&canonical).unwrap();
        let digest = eip191_digest(&msg_bytes);
        let (sig, rec_id): (k256::ecdsa::Signature, k256::ecdsa::RecoveryId) =
            sk.sign_prehash(&digest).unwrap();
        let mut sig_65 = [0u8; 65];
        sig_65[..64].copy_from_slice(&sig.to_bytes());
        sig_65[64] = Into::<u8>::into(rec_id) + 27;

        let envelope = SandboxEnvelope {
            wallet_address: addr,
            signed_message_b64: base64::engine::general_purpose::STANDARD.encode(&msg_bytes),
            wallet_signature: Bytes::from(sig_65.to_vec()),
        };
        let crypto = crypto_for_tests();
        let parsed = verify_envelope(&envelope, &crypto).expect("must verify");
        assert_eq!(parsed.action, "POST:/api/sandbox/sb-orphan-xyz/stop");
        assert_eq!(parsed.resource_id, "sb-orphan-xyz");
        // Most important: AdminSigner.address == envelope's wallet_address
        // == recovered address.
        assert_eq!(envelope.wallet_address, signer.address);
    }
    #[test]
    fn envelope_names_only_the_sandbox_its_resource_id_carries() {
        let env = crate::mocks::signed_envelope_for(&[0x11; 32], "start", "sb-new");
        assert!(envelope_names_sandbox(&env, Some("sb-new")));
        assert!(!envelope_names_sandbox(&env, Some("sb-old")));
        assert!(!envelope_names_sandbox(&env, None));
        let unnamed = crate::mocks::signed_envelope(&[0x11; 32], "start");
        assert!(!envelope_names_sandbox(&unnamed, Some("")));
        let mut garbled = env.clone();
        garbled.signed_message_b64 = "!!!".into();
        assert!(!envelope_names_sandbox(&garbled, Some("sb-new")));
    }

    #[test]
    fn boot_ticket_is_reserved_for_attestor_create_not_owner_env() {
        let mut env =
            serde_json::json!({"SEAL_BOOT_TICKET":"forged-owner-value","API_KEY":"other"})
                .as_object()
                .unwrap()
                .clone();
        apply_boot_ticket(&mut env, Some("attestor-ticket"));
        assert_eq!(env["SEAL_BOOT_TICKET"], "attestor-ticket");
        assert_eq!(env["API_KEY"], "other");
        apply_boot_ticket(&mut env, None);
        assert!(!env.contains_key("SEAL_BOOT_TICKET"));
    }

    #[test]
    fn the_rust_encoder_round_trips_0g_sandbox_signed_messages_byte_for_byte() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../testdata/0g-sandbox-signer-vectors.json"
        ))
        .expect("the 0g-sandbox signer vectors");
        for case in vectors
            .as_array()
            .expect("cases")
            .iter()
            .filter(|c| c.get("bodySha256").is_some())
        {
            let message = case["message"].as_str().expect("the exact message bytes");
            let parsed: CanonicalSignedMessage =
                serde_json::from_str(message).expect("the message parses");
            let reencoded = serde_json::to_vec(&parsed).expect("re-encode");
            assert_eq!(
                reencoded.as_slice(),
                message.as_bytes(),
                "the case {:?} re-encodes to the same bytes 0g-sandbox signed",
                case["name"].as_str().unwrap()
            );
            let b64 = base64::engine::general_purpose::STANDARD.encode(&reencoded);
            assert_eq!(b64, case["messageB64"].as_str().unwrap());
        }
    }

    async fn bound_admin_request_capture(op: BoundAdminOp) -> serde_json::Value {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (request_seen, request) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let read = socket.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..read]).to_string();
            let body = match op {
                BoundAdminOp::Get => "{\"id\":\"sb-4\",\"state\":\"stopped\"}",
                _ => "{}",
            };
            socket
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes())
                .await
                .unwrap();
            let _ = request_seen.send(text);
        });
        let mut sandbox = HttpSandbox::new(
            format!("http://{address}"),
            "http://attestor.test",
            Vec::new(),
            Vec::new(),
            Some(AdminSigner::from_priv([0x77; 32]).unwrap()),
            Some(format!("{:#x}", Address::repeat_byte(0x33))),
        );
        sandbox.http = reqwest::Client::builder().no_proxy().build().unwrap();
        let seal = SealId::repeat_byte(0xaa);
        match op {
            BoundAdminOp::Start => sandbox.start_as_app(seal, "sb-9").await.unwrap(),
            BoundAdminOp::Delete => sandbox.admin_delete("sb-4").await.unwrap(),
            BoundAdminOp::Get => {
                sandbox.get_sandbox("sb-4").await.unwrap();
            }
        }
        server.abort();
        let http = request.await.expect("the provider saw the request");
        let headers: std::collections::HashMap<String, String> = http
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
            .collect();
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(headers["x-signed-message"].as_bytes())
            .unwrap();
        serde_json::from_slice(&msg_bytes).unwrap()
    }

    #[derive(Clone, Copy)]
    enum BoundAdminOp {
        Start,
        Delete,
        Get,
    }

    fn empty_body_sha256() -> String {
        use sha2::Digest as _;
        format!("0x{}", hex::encode(sha2::Sha256::digest(b"")))
    }

    #[tokio::test]
    async fn an_app_identity_start_is_request_bound() {
        let canonical = bound_admin_request_capture(BoundAdminOp::Start).await;
        assert_eq!(canonical["action"], serde_json::json!("POST:/api/sandbox/sb-9/start"));
        assert_eq!(
            canonical["body_sha256"].as_str().unwrap_or_default(),
            empty_body_sha256()
        );
    }

    #[tokio::test]
    async fn an_admin_delete_is_request_bound() {
        let canonical = bound_admin_request_capture(BoundAdminOp::Delete).await;
        assert_eq!(canonical["action"], serde_json::json!("DELETE:/api/sandbox/sb-4/force"));
        assert_eq!(
            canonical["body_sha256"].as_str().unwrap_or_default(),
            empty_body_sha256()
        );
    }

    #[tokio::test]
    async fn a_get_sandbox_is_request_bound() {
        let canonical = bound_admin_request_capture(BoundAdminOp::Get).await;
        assert_eq!(canonical["action"], serde_json::json!("GET:/api/sandbox/sb-4"));
        assert_eq!(
            canonical["body_sha256"].as_str().unwrap_or_default(),
            empty_body_sha256()
        );
    }

    #[tokio::test]
    async fn start_as_app_targets_the_lifecycle_path_with_the_admin_signer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (request_seen, request) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let read = socket.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..read]).to_string();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            let _ = request_seen.send(text);
        });
        let signer = AdminSigner::from_priv([0x77; 32]).unwrap();
        let mut sandbox = HttpSandbox::new(
            format!("http://{address}"),
            "http://attestor.test",
            Vec::new(),
            Vec::new(),
            Some(AdminSigner::from_priv([0x77; 32]).unwrap()),
            Some(format!("{:#x}", Address::repeat_byte(0x33))),
        );
        sandbox.http = reqwest::Client::builder().no_proxy().build().unwrap();

        sandbox
            .start_as_app(SealId::repeat_byte(0xaa), "sb-9")
            .await
            .expect("the app-identity start is accepted");
        server.abort();
        let http = request.await.expect("the provider saw the request");
        let request_line = http.lines().next().unwrap();
        assert!(
            request_line.contains("/api/sandbox/sb-9/start"),
            "{request_line}"
        );
        assert!(request_line.starts_with("POST "), "{request_line}");
        let headers: std::collections::HashMap<String, String> = http
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
            .collect();
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(headers["x-signed-message"].as_bytes())
            .unwrap();
        let canonical: CanonicalSignedMessage = serde_json::from_slice(&msg_bytes).unwrap();
        assert_eq!(canonical.action, "POST:/api/sandbox/sb-9/start");
        assert_eq!(canonical.resource_id, "sb-9");
        assert_eq!(canonical.payload, serde_json::json!({}));
        assert_eq!(
            canonical.provider.as_deref(),
            Some(format!("{:#x}", Address::repeat_byte(0x33)).as_str())
        );
        let now = chrono::Utc::now().timestamp();
        assert!(
            canonical.expires_at > now && canonical.expires_at <= now + 240,
            "{}",
            canonical.expires_at
        );
        let sig = hex::decode(headers["x-wallet-signature"].trim_start_matches("0x")).unwrap();
        use crate::traits::CryptoModule as _;
        let crypto = crate::crypto::RealCrypto::new_for_test([0u8; 32]);
        let recovered = crypto
            .recover_signer(&eip191_digest(&msg_bytes), &sig)
            .unwrap();
        assert_eq!(recovered, signer.address());
        assert_eq!(headers["x-wallet-address"], format!("{:#x}", signer.address()));
    }

    #[test]
    fn a_signed_request_is_bound_to_everything_it_sends_and_never_repeats() {
        let signer = AdminSigner::from_priv([0x42; 32]).unwrap();
        let receiver = Address::repeat_byte(0xb0);
        let signed_message = || {
            let request = signer
                .sign_request(receiver, "POST", "/api/sandbox?on_behalf_of=0x01", "", b"{}")
                .unwrap();
            assert_eq!(request.wallet, format!("{:#x}", signer.address()));
            let envelope = SandboxEnvelope {
                wallet_address: signer.address(),
                signed_message_b64: request.signed_message,
                wallet_signature: request.signature.parse().unwrap(),
            };
            verify_envelope(&envelope, &crypto_for_tests()).expect("signed by the app signer")
        };
        let message = signed_message();
        assert_eq!(message.action, "POST:/api/sandbox?on_behalf_of=0x01");
        assert_eq!(message.body_sha256, Some(sha256_hex(b"{}")));
        assert_eq!(message.provider, Some(format!("{receiver:#x}")));
        assert_eq!(message.resource_id, "");
        let left = message.expires_at - chrono::Utc::now().timestamp();
        assert!((200..=300).contains(&left), "expires in {left} s");
        assert_ne!(message.nonce, signed_message().nonce);
    }
}
