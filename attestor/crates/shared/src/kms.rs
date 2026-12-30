//! KMS client abstraction + dev mock + tapp-server gRPC impl.
//!
//! One derivation: `derive(material)` — a per-`material` key, called for
//! every agentSeal (material = chainId‖contract‖sealId; see
//! `crypto::seal_material`). In production this is a threshold-BLS DPRF at
//! the KMS (0g-kms#1): the master is never reconstructed and, being one-way,
//! one leaked agentSeal exposes no sibling. The attestor holds no fleet-wide
//! master and no app-scoped key.
//!
//! All three binaries (api/worker/indexer) must resolve to the **same**
//! upstream KMS — otherwise derived keys diverge and decrypt/verify fails.
//! `MockKmsClient` derives locally from a dev secret; `TappKmsClient` goes
//! over local gRPC to tapp-server's `GetSecretResource`, which signs the
//! KMS request, decrypts the ECIES response, and hands us plaintext.

use async_trait::async_trait;

#[async_trait]
pub trait KmsClient: Send + Sync {
    /// Per-`material` derivation — one agentSeal per call. `material` is the
    /// opaque binding built by `crypto::seal_material`.
    async fn derive(&self, material: &[u8]) -> anyhow::Result<[u8; 32]>;

    /// The version-2 key of `material`: derived from the KMS's BLS master and
    /// its symmetric master K together, so a quantum computer cannot recompute
    /// it from anything public. A different key from `derive`'s. Needs
    /// tapp-server >= 0.12.0 and a KMS cluster that has K; anything less is an
    /// error, never a version-1 key.
    async fn derive_v2(&self, material: &[u8]) -> anyhow::Result<[u8; 32]>;
}

/// Dev-only mock backed by a caller-supplied 32-byte key.
/// **DO NOT USE IN PRODUCTION.** Env schema mirrors `MOCK_APP_PRIVATE_KEY`
/// for TEE: set `MOCK_APP_SECRET=0x<64 hex>` in dev/CI.
pub struct MockKmsClient {
    key: [u8; 32],
}

impl MockKmsClient {
    /// Historical dev default (kept for tests & backwards compatibility).
    /// New code should use `from_hex` against an env-supplied value.
    pub const DEV_MASTER_KEY: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];

    pub fn dev() -> Self {
        Self {
            key: Self::DEV_MASTER_KEY,
        }
    }

    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn from_hex(hex_str: &str) -> anyhow::Result<Self> {
        let trimmed = hex_str.trim_start_matches("0x");
        let bytes =
            hex::decode(trimmed).map_err(|e| anyhow::anyhow!("MOCK_APP_SECRET hex decode: {e}"))?;
        if bytes.len() != 32 {
            anyhow::bail!("MOCK_APP_SECRET must be 32 bytes, got {}", bytes.len());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(Self { key })
    }
}

impl MockKmsClient {
    fn expand(&self, material: &[u8], info: &[u8]) -> anyhow::Result<[u8; 32]> {
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(material), &self.key);
        let mut out = [0u8; 32];
        hkdf.expand(info, &mut out)
            .map_err(|e| anyhow::anyhow!("mock derive hkdf expand: {e}"))?;
        Ok(out)
    }
}

#[async_trait]
impl KmsClient for MockKmsClient {
    /// Mirrors the real DPRF's per-material isolation with a local HKDF:
    /// deterministic, material-sensitive (distinct materials → distinct
    /// keys), so tests and local dev exercise per-seal derivation without a
    /// KMS cluster. NOT the real construction — dev only.
    async fn derive(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        self.expand(material, b"mock-dprf.v1")
    }

    async fn derive_v2(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        self.expand(material, b"mock-dprf.v2")
    }
}

/// Startup guard for the post-quantum switches (`verify_v2_available`), for the
/// binaries that act on them.
pub async fn verify_pq_switches(
    kms: &dyn KmsClient,
    pq_keys: bool,
    pq_data_keys: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        pq_keys || !pq_data_keys,
        "ATTESTOR_PQ_DATA_KEYS_ENABLED needs ATTESTOR_PQ_KEYS_ENABLED: an agent without its \
         post-quantum root cannot open the data keys sealed to it"
    );
    if pq_keys {
        verify_v2_available(kms).await?;
    }
    Ok(())
}

/// Startup guard for `pq_keys_enabled`: the KMS path serves version-2 keys,
/// per material and distinct from version 1. A tapp-server before 0.12.0 or a
/// KMS without K stops the boot here rather than failing every provision.
pub async fn verify_v2_available(kms: &dyn KmsClient) -> anyhow::Result<()> {
    let a = kms.derive_v2(b"0g-kms-selfcheck:a").await.map_err(|e| {
        anyhow::anyhow!("ATTESTOR_PQ_KEYS_ENABLED is on, but the KMS serves no version-2 key: {e}")
    })?;
    let b = kms.derive_v2(b"0g-kms-selfcheck:b").await?;
    let v1 = kms.derive(b"0g-kms-selfcheck:a").await?;
    anyhow::ensure!(
        a != b && a != v1,
        "KMS version-2 keys are not distinct per material and version"
    );
    Ok(())
}

/// Startup guard against the silent-fallback hazard: derive two distinct
/// materials and require distinct keys. If they match, the KMS path is
/// collapsing every seal to one key — the tell-tale of a tapp-server that
/// predates the `material` passthrough (0g-tapp#33) and drops the field.
/// Every agentSeal would otherwise derive identically; fail loud at boot
/// instead. Cheap, and a no-op-cost sanity check even against a good KMS.
pub async fn verify_material_honored(kms: &dyn KmsClient) -> anyhow::Result<()> {
    let a = kms.derive(b"0g-kms-selfcheck:a").await?;
    let b = kms.derive(b"0g-kms-selfcheck:b").await?;
    if a == b {
        anyhow::bail!(
            "KMS returned identical keys for different material — the KMS path \
             is not honoring `material` (likely a tapp-server without the \
             0g-tapp#33 passthrough). Refusing to start: every agentSeal would \
             derive to the same key. Upgrade tapp-server before this attestor."
        );
    }
    Ok(())
}

const ASKED_EVERY: std::time::Duration = std::time::Duration::from_secs(35);

pub async fn keep_ready(kms: std::sync::Arc<dyn KmsClient>) {
    loop {
        tokio::time::sleep(ASKED_EVERY).await;
        if let Err(error) = kms.derive_v2(b"0g-kms-selfcheck:a").await {
            tracing::warn!(%error, "the KMS did not answer");
        }
    }
}

// ── tapp-server gRPC (GetSecretResource, LOCAL ACCESS ONLY) ────────────

use crate::tapp_grpc;
use crate::Config;
use tonic::transport::Channel;

/// Which key of a material a `GetSecretResource` call asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyVersion {
    V1,
    V2,
}

fn secret_from_response(
    version: KeyVersion,
    resp: tapp_grpc::proto::GetSecretResourceResponse,
) -> anyhow::Result<[u8; 32]> {
    anyhow::ensure!(resp.success, "GetSecretResource failed: {}", resp.message);
    anyhow::ensure!(resp.secret.len() == 32,
        "GetSecretResource bad secret length: {}", resp.secret.len());
    // A tapp-server before 0.12.0 ignores key_version in the request, answers
    // with the version-1 key and leaves the field 0.
    let (scheme, answered) = match version {
        KeyVersion::V1 => (crate::tee::COMMITMENT_V1, resp.key_version <= 1),
        KeyVersion::V2 => (crate::tee::COMMITMENT_V2, resp.key_version == 2),
    };
    anyhow::ensure!(
        answered,
        "GetSecretResource answered with key version {} (tapp-server before 0.12.0 has no version 2)",
        resp.key_version
    );
    crate::tee::validate_measured_commitment(
        scheme,
        &resp.commitment_scheme,
        &resp.commitment,
        resp.measured_in_evidence,
    )?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&resp.secret);
    Ok(out)
}

/// Fetches KMS-derived key material via tapp-server's `GetSecretResource`
/// RPC. tapp-server signs the upstream KMS request with its in-memory key,
/// decrypts the ECIES response, and returns the 32-byte plaintext to us
/// over the local gRPC socket — no crypto work required on this side.
///
/// The gRPC channel is reused across calls; `derive()` runs once per
/// agentSeal (deploy/provision/clone/transfer), plus the startup self-check.
pub struct TappKmsClient {
    channel: Channel,
    app_id: String,
}

impl TappKmsClient {
    pub async fn connect(cfg: &Config) -> anyhow::Result<Self> {
        let channel = tapp_grpc::connect(cfg).await?;
        let app_id = tapp_grpc::require_app_id(cfg)?;
        Ok(Self { channel, app_id })
    }

    /// One `GetSecretResource` call (with retry/backoff) for the given
    /// `material`. `material` is sent hex-encoded; tapp-server forwards it
    /// verbatim to KMS `/app-key`.
    ///
    /// NOTE (silent-fallback hazard): a tapp-server that predates the
    /// `material` passthrough (0g-tapp#33) will ignore the field (protobuf
    /// drops unknown fields) and return the same empty-material key for EVERY
    /// material — so every agentSeal would derive identically. The startup
    /// self-check in the binaries (two materials must differ) guards this;
    /// do not remove it until every tapp-server is known-upgraded.
    async fn fetch(&self, material: &[u8], version: KeyVersion) -> anyhow::Result<[u8; 32]> {
        use tapp_grpc::proto::tapp_service_client::TappServiceClient;
        use tapp_grpc::proto::GetSecretResourceRequest;

        let mut client = TappServiceClient::new(self.channel.clone());
        let mut last_err = anyhow::anyhow!("GetSecretResource never attempted");
        let material_hex = hex::encode(material);

        for attempt in 1u32..=Self::MAX_ATTEMPTS {
            // Bound each call. tonic has no default deadline, so without this
            // a tapp/KMS that accepts the request but never responds hangs the
            // caller FOREVER — and in a request handler, axum then cancels the
            // whole future on client disconnect, leaving no trace (observed:
            // a minutes-long KMS derive made /deploy silently drop the seal).
            // A timeout turns "hang" into a retryable error, and after the
            // last attempt into a clean surfaced failure.
            let call = client.get_secret_resource(GetSecretResourceRequest {
                app_id: self.app_id.clone(),
                material: material_hex.clone(),
                // 0 for version 1: byte-identical to the request before versions.
                key_version: match version {
                    KeyVersion::V1 => 0,
                    KeyVersion::V2 => 2,
                },
            });
            let outcome = tokio::time::timeout(Self::CALL_TIMEOUT, call).await;

            let err = match outcome {
                Ok(Ok(r)) => {
                    return secret_from_response(version, r.into_inner());
                }
                Ok(Err(e)) => anyhow::anyhow!("GetSecretResource RPC failed: {}", e),
                Err(_) => anyhow::anyhow!(
                    "GetSecretResource timed out after {}s (tapp/KMS unresponsive — \
                     if the KMS DPRF derive is legitimately this slow, that is the \
                     bug to fix, not this timeout)",
                    Self::CALL_TIMEOUT.as_secs()
                ),
            };

            let delay = std::time::Duration::from_secs(attempt as u64);
            tracing::warn!(attempt, error = %err, "GetSecretResource failed, retrying in {}s", delay.as_secs());
            last_err = err;
            if attempt < Self::MAX_ATTEMPTS {
                tokio::time::sleep(delay).await;
            }
        }
        Err(last_err)
    }
}

impl TappKmsClient {
    /// Per-call ceiling on the tapp/KMS round-trip. Generous enough for a
    /// healthy DPRF derive, low enough that a request handler fails in
    /// bounded time instead of hanging.
    const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
    /// Retry budget. Worst case ≈ MAX_ATTEMPTS × CALL_TIMEOUT + backoff before
    /// a surfaced failure — kept small so /deploy and /provision fail loud
    /// rather than tying up a request for minutes.
    const MAX_ATTEMPTS: u32 = 3;
}

#[async_trait]
impl KmsClient for TappKmsClient {
    async fn derive(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        self.fetch(material, KeyVersion::V1).await
    }

    async fn derive_v2(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
        self.fetch(material, KeyVersion::V2).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measured_response() -> tapp_grpc::proto::GetSecretResourceResponse {
        tapp_grpc::proto::GetSecretResourceResponse {
            success: true,
            secret: vec![255; 32],
            commitment_scheme: "poseidon-bn254-4-v1".into(),
            commitment: vec![1; 32],
            measured_in_evidence: true,
            ..Default::default()
        }
    }

    #[test]
    fn generic_secret_remains_opaque_even_outside_curve_scalar_ranges() {
        assert_eq!(secret_from_response(KeyVersion::V1, measured_response()).unwrap(), [255; 32]);
    }

    #[test]
    fn generic_secret_requires_measured_canonical_commitment() {
        let mutations: [fn(&mut tapp_grpc::proto::GetSecretResourceResponse); 5] = [
            |r| r.success = false,
            |r| r.secret.truncate(31),
            |r| r.measured_in_evidence = false,
            |r| r.commitment_scheme = "other".into(),
            |r| r.commitment = vec![255; 32],
        ];
        for mutate in mutations {
            let mut response = measured_response();
            mutate(&mut response);
            assert!(secret_from_response(KeyVersion::V1, response).is_err());
        }
    }

    /// A version-1 key never passes for a version-2 one, whichever of the two
    /// places that name the version says so, and the other way round.
    #[test]
    fn the_key_version_asked_for_is_the_one_accepted() {
        let v1 = measured_response();
        let v2 = tapp_grpc::proto::GetSecretResourceResponse {
            commitment_scheme: "poseidon-bn254-4-v2".into(),
            key_version: 2,
            ..measured_response()
        };
        assert_eq!(secret_from_response(KeyVersion::V2, v2.clone()).unwrap(), [255; 32]);
        assert!(secret_from_response(KeyVersion::V1, v2.clone()).is_err());
        // An old tapp-server: the field was ignored, version 1 came back.
        assert!(secret_from_response(KeyVersion::V2, v1.clone()).is_err());
        let mut mixed = v1;
        mixed.key_version = 2;
        assert!(secret_from_response(KeyVersion::V2, mixed).is_err());
        let mut mixed = v2;
        mixed.key_version = 1;
        assert!(secret_from_response(KeyVersion::V2, mixed).is_err());
    }

    /// A KMS that ignores material (returns one key for everything) —
    /// simulates an un-upgraded tapp-server dropping the passthrough field.
    struct MaterialIgnoringKms([u8; 32]);
    #[async_trait]
    impl KmsClient for MaterialIgnoringKms {
        async fn derive(&self, _material: &[u8]) -> anyhow::Result<[u8; 32]> {
            Ok(self.0) // BUG being guarded: same key regardless of material
        }
        async fn derive_v2(&self, _material: &[u8]) -> anyhow::Result<[u8; 32]> {
            Ok(self.0)
        }
    }

    #[tokio::test]
    async fn material_selfcheck_passes_for_honoring_kms() {
        assert!(verify_material_honored(&MockKmsClient::dev()).await.is_ok());
    }

    #[tokio::test]
    async fn material_selfcheck_rejects_material_ignoring_kms() {
        let err = verify_material_honored(&MaterialIgnoringKms([5u8; 32]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("material"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn v2_selfcheck_needs_keys_distinct_per_material_and_version() {
        assert!(verify_v2_available(&MockKmsClient::dev()).await.is_ok());
        assert!(verify_v2_available(&MaterialIgnoringKms([5u8; 32])).await.is_err());
    }

    #[derive(Default)]
    struct EverySecondFails(std::sync::Mutex<Vec<Vec<u8>>>);
    #[async_trait]
    impl KmsClient for EverySecondFails {
        async fn derive(&self, _material: &[u8]) -> anyhow::Result<[u8; 32]> {
            anyhow::bail!("a version-1 key was asked for")
        }
        async fn derive_v2(&self, material: &[u8]) -> anyhow::Result<[u8; 32]> {
            let mut asked = self.0.lock().unwrap();
            asked.push(material.to_vec());
            anyhow::ensure!(asked.len() % 2 == 0, "down");
            Ok([1; 32])
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_kms_is_asked_for_the_same_key_over_and_over_whatever_it_answered() {
        let kms = std::sync::Arc::new(EverySecondFails::default());
        let an_hour = std::time::Duration::from_secs(3600);
        assert!(tokio::time::timeout(an_hour, keep_ready(kms.clone())).await.is_err());
        let asked = kms.0.lock().unwrap();
        assert_eq!(asked.len(), 102);
        assert!(asked.iter().all(|m| m == b"0g-kms-selfcheck:a"));
    }

    #[tokio::test]
    async fn mock_kms_derive_is_deterministic_and_material_scoped() {
        let kms = MockKmsClient::dev();
        let a1 = kms.derive(b"material-a").await.unwrap();
        let a2 = kms.derive(b"material-a").await.unwrap();
        assert_eq!(a1, a2, "same material → same key");
        let b = kms.derive(b"material-b").await.unwrap();
        assert_ne!(a1, b, "different material → different key");
        // Per-seal derivation must not hand back the mock's secret itself.
        assert_ne!(a1, MockKmsClient::DEV_MASTER_KEY);
    }
}
