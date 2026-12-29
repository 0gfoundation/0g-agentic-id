//! GET /config — public deploy-time settings the frontend needs.
//!
//! All values are public infrastructure config — same for every deploy on
//! this attestor instance — so exposing them is fine.
//!
//! Two endpoints are exposed because the agent container has two distinct
//! audiences:
//!   - **Serve**:     public service entry (`/hello` etc.). Same URL
//!                    written on chain via `tokenURI` as AgentCard.url.
//!   - **Dashboard**: owner-only operator view, used by the deploy console.

use crate::state::AppState;
use axum::extract::State;
use axum::Json;
use serde::Serialize;

/// Whom an owner signs for when a 0G account pays for the sandbox.
#[derive(Serialize)]
pub struct SandboxBrokerInfo {
    pub app_id: String,
    pub url: String,
    /// null while this attestor cannot say who the broker is: there is nobody
    /// to sign for then. While it cannot be verified, the last known one; a
    /// stop signed for it goes through, a create or a start does not.
    pub signer: Option<String>,
}

/// Where storage paid from 0G accounts is bought (`ATTESTOR_ACCOUNT_*`,
/// `ATTESTOR_STORAGE_*`). What a client needs to sign in and offer a card;
/// the payouts contract is part of what is signed and is nobody else's
/// business here.
#[derive(Serialize)]
pub struct StorageAccountsInfo {
    pub relayer: String,
    pub chain_id: u64,
    pub account_url: String,
    pub signin_domain: String,
    pub card_micros: i64,
    pub deploy_awaits_card: bool,
    /// Where the owner confirms a card in their own account; there is no
    /// page of ours yet.
    pub confirm_url: Option<String>,
}

#[derive(Serialize)]
pub struct ConfigResponse {
    pub sandbox_proxy_addr: String,
    pub agent_serve_port: u16,
    pub agent_serve_path: String,
    pub agent_dashboard_port: u16,
    pub agent_dashboard_path: String,
    pub chain_rpc: String,
    pub chain_id: u64,
    pub agentic_id_addr: String,

    // The apps an agent depends on. A wallet that pays from a deposit
    // acknowledges `sandbox_app_id` (TappRegistry.acknowledgeApps); the
    // others are for whoever checks their code. Empty/null: not set (dev /
    // mock setup).
    pub tapp_registry_addr: String,
    pub attestor_app_id: Option<String>,
    pub kms_app_id: Option<String>,
    pub sandbox_app_id: Option<String>,
    pub sandbox_provider_addr: Option<String>,
    pub sandbox_serving_addr: Option<String>,
    pub sandbox_snapshot: String,
    /// The apps a wallet that pays from a deposit acknowledges on TappRegistry
    /// before it buys a sandbox. Nobody acknowledges anything else. An attestor
    /// that does not say this wants all three apps from everybody.
    pub deposit_ack_app_ids: Vec<String>,
    /// Absent where sandboxes are paid from a deposit only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_broker: Option<SandboxBrokerInfo>,
    /// Absent where no 0G account pays for storage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageAccountsInfo>,

    // Protocol-domain siblings of agentic_id_addr, served so ONE URL
    // describes the whole environment (SDK bootstrap) — the attestor
    // never writes to the reputation contracts (its only call is the
    // startup getIdentityRegistry() anchor check on verified_feedback_addr).
    /// DEPRECATED AgenticIDReputationRegistry fork. Still verifies the legacy
    /// personal_sign ServeProof digest, so it must be paused; clients use
    /// `verified_feedback_addr`.
    pub reputation_registry_addr: Option<String>,
    /// VerifiedFeedbackRegistry proxy — also the ServeProof validator: the
    /// worker injects this same address into every new container as
    /// `VERIFIED_FEEDBACK_ADDR`, and sealed signs the EIP-191 version-0x00
    /// digest bound to it. Verifiers (SDK, console say-hi) recover against
    /// it; absent → this environment's proofs are unverifiable.
    pub verified_feedback_addr: Option<String>,
    pub feedback_batcher_addr: Option<String>,
    pub clone_gate_addr: Option<String>,
    pub standard_clone_authorizer_addr: Option<String>,
    /// The sandbox provider's management API base — SDK clients call its
    /// owner-signed GET /api/balance for the EFFECTIVE spendable balance
    /// (on-chain minus reservations and outstanding off-chain debt), which
    /// is what the provider's create/start gates actually enforce.
    pub sandbox_endpoint: Option<String>,
    pub tee_data_verifier_addr: Option<String>,

    /// Frameworks deploys may select, each with the sealed image for its
    /// runtime (`image` omitted → default `sandbox_snapshot`). The SDK
    /// resolves the right image per framework from this at deploy time; the
    /// deploy route enforces the name list pre-mint (this copy is UX, that
    /// copy is the boundary).
    pub frameworks: Vec<attestor_shared::Framework>,

    pub console_origins: Vec<String>,

    /// Present (`"agent-seal-ecies-v1"`) when this deployment's sealed
    /// images open a sealed secret env (issue #166): the SDK then seals the
    /// inference key to the agent's agentSeal key (`GET /agent-seal-pubkey`)
    /// instead of signing it into the create envelope in clear. Omitted when
    /// `ATTESTOR_SECRET_ENV_ENABLED` is off, so older SDKs and images keep
    /// the plain `API_KEY` path. LEGACY(model-key): it describes only the key
    /// sent with the create (`OWNER_ENV_KEYS` in `sandbox.rs`) and goes with
    /// it; nothing about keys in the credential set depends on it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_env_scheme: Option<&'static str>,
    /// What each configured image supports, whether or not
    /// `secret_env_scheme` is advertised: a model key in the credential set
    /// is checked against it too.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inference_capabilities: Vec<attestor_shared::config::InferenceCapability>,
    pub provider_registry_schema: u8,
    pub provider_registry_version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_registry_digest: Option<String>,
    /// This attestor's own build version (CARGO_PKG_VERSION).
    pub sandbox_grantee: Option<String>,
    pub attestor_version: &'static str,
    /// Newest published CLI/SDK version (ATTESTOR_CLI_LATEST) — an older CLI
    /// prints an update hint. Absent when the operator has not set it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_latest: Option<String>,
    /// Operator-written release note shown with the update hint
    /// (ATTESTOR_CLI_NOTES).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_notes: Option<String>,
}

fn none_if_empty(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// The advertised secret-env scheme, if the operator enabled it.
fn secret_env_scheme(enabled: bool) -> Option<&'static str> {
    enabled.then_some(attestor_shared::config::SECRET_ENV_SCHEME)
}

pub async fn handle(
    State(state): State<AppState>,
) -> crate::error::ApiResult<Json<ConfigResponse>> {
    let registry = super::providers::load_verified(&state).await?;
    let connection =
        state.sandbox.service_identity().await.map_err(|_| {
            crate::error::ApiError::unavailable("sandbox identity lookup unavailable")
        })?;
    let (provider, endpoint) = connection.map(|(p, url)| (Some(p), Some(url))).unwrap_or((
        state.cfg.sandbox_provider_addr,
        Some(state.cfg.sandbox_endpoint.clone()),
    ));
    let sandbox_broker = match &state.cfg.sandbox_broker {
        Some(broker) => Some(SandboxBrokerInfo {
            app_id: broker.app_id.clone(),
            url: broker.url.clone(),
            signer: state.ways.signer_shown().await.map(|a| format!("{a:#x}")),
        }),
        None => None,
    };
    let storage = state.cfg.storage_accounts.as_ref().map(|accounts| {
        StorageAccountsInfo {
            relayer: accounts.relayer.clone(),
            chain_id: state.cfg.chain_id,
            account_url: accounts.account_url.clone(),
            signin_domain: accounts.signin_domain.clone(),
            card_micros: accounts.card_micros,
            deploy_awaits_card: true,
            confirm_url: None,
        }
    });
    Ok(Json(ConfigResponse {
        sandbox_proxy_addr: state.cfg.sandbox_proxy_addr.clone(),
        agent_serve_port: state.cfg.agent_serve_port,
        agent_serve_path: state.cfg.agent_serve_path.clone(),
        agent_dashboard_port: state.cfg.agent_dashboard_port,
        agent_dashboard_path: state.cfg.agent_dashboard_path.clone(),
        chain_rpc: state.cfg.chain_rpc.clone(),
        chain_id: state.cfg.chain_id,
        agentic_id_addr: format!("{:#x}", state.cfg.agentic_id_addr),

        tapp_registry_addr: format!("{:#x}", state.cfg.tapp_registry_addr),
        attestor_app_id: state.cfg.app_id.clone(),
        kms_app_id: state.cfg.kms_app_id.clone(),
        sandbox_app_id: state.cfg.sandbox_app_id.clone(),
        sandbox_provider_addr: provider.map(|a| format!("{:#x}", a)),
        sandbox_serving_addr: state.cfg.sandbox_serving_addr.map(|a| format!("{:#x}", a)),
        sandbox_snapshot: state.cfg.sandbox_snapshot.clone(),
        deposit_ack_app_ids: super::preflight::deposit_ack(&state.cfg)
            .map(|(_, app_id)| app_id.to_string())
            .into_iter()
            .collect(),
        sandbox_broker,
        storage,
        reputation_registry_addr: state
            .cfg
            .reputation_registry_addr
            .map(|a| format!("{:#x}", a)),
        verified_feedback_addr: state
            .cfg
            .verified_feedback_addr
            .map(|a| format!("{:#x}", a)),
        feedback_batcher_addr: state.cfg.feedback_batcher_addr.map(|a| format!("{:#x}", a)),
        clone_gate_addr: state.cfg.clone_gate_addr.map(|a| format!("{:#x}", a)),
        standard_clone_authorizer_addr: state
            .cfg
            .standard_clone_authorizer_addr
            .map(|a| format!("{:#x}", a)),
        sandbox_endpoint: endpoint.filter(|s| !s.is_empty()),
        tee_data_verifier_addr: state
            .cfg
            .tee_data_verifier_addr
            .map(|a| format!("{:#x}", a)),
        frameworks: state.cfg.frameworks.clone(),
        console_origins: state.cfg.console_origins.clone(),
        secret_env_scheme: secret_env_scheme(state.cfg.secret_env_enabled),
        inference_capabilities: state.cfg.inference_capabilities(),
        provider_registry_schema: 1,
        provider_registry_version: registry.as_ref().map_or(0, |r| r.version),
        provider_registry_digest: registry
            .as_ref()
            .map(|r| attestor_shared::provider_registry::accepted_digest(&r.update)),
        sandbox_grantee: state.sandbox_grantee.clone(),
        attestor_version: env!("CARGO_PKG_VERSION"),
        cli_latest: none_if_empty(&state.cfg.cli_latest),
        cli_notes: none_if_empty(&state.cfg.cli_notes),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_env_scheme_is_advertised_only_when_enabled() {
        assert_eq!(secret_env_scheme(true), Some("agent-seal-ecies-v1"));
        assert_eq!(secret_env_scheme(false), None);
    }

    #[test]
    fn none_if_empty_maps_blank_to_absent() {
        assert_eq!(none_if_empty(""), None);
        assert_eq!(none_if_empty("0.1.8"), Some("0.1.8".to_string()));
    }

    #[tokio::test]
    async fn config_names_the_sandbox_grantee_or_null() {
        use axum::body::Body;
        use tower::util::ServiceExt;

        let grantee = alloy::primitives::Address::repeat_byte(0x77);
        let hex = format!("{grantee:#x}");
        for (configured, expected) in [
            (Some(hex.clone()), serde_json::json!(hex)),
            (None, serde_json::Value::Null),
        ] {
            let mut state = crate::state::state_for_tests();
            state.sandbox_grantee = configured;
            let response = crate::routes::router(state)
                .oneshot(
                    axum::http::Request::get("/config")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let body: serde_json::Value =
                serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap())
                    .unwrap();
            assert_eq!(body["sandbox_grantee"], expected);
        }
    }

    // The hint channel keys off cli_latest being ABSENT vs present in the
    // JSON (review #170): pin the actual serialization, not just the helper.
    fn sample(cli_latest: &str, cli_notes: &str) -> ConfigResponse {
        ConfigResponse {
            sandbox_proxy_addr: String::new(),
            agent_serve_port: 8080,
            agent_serve_path: "/hello".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
            chain_rpc: String::new(),
            chain_id: 16602,
            agentic_id_addr: String::new(),
            tapp_registry_addr: String::new(),
            attestor_app_id: None,
            kms_app_id: None,
            sandbox_app_id: None,
            sandbox_provider_addr: None,
            sandbox_serving_addr: None,
            sandbox_snapshot: String::new(),
            deposit_ack_app_ids: vec![],
            sandbox_broker: None,
            storage: None,
            reputation_registry_addr: None,
            verified_feedback_addr: None,
            feedback_batcher_addr: None,
            clone_gate_addr: None,
            standard_clone_authorizer_addr: None,
            sandbox_endpoint: None,
            tee_data_verifier_addr: None,
            frameworks: vec![],
            console_origins: vec![],
            secret_env_scheme: None,
            inference_capabilities: vec![],
            provider_registry_schema: 1,
            provider_registry_version: 0,
            provider_registry_digest: None,

            sandbox_grantee: None,
            attestor_version: "9.9.9",
            cli_latest: none_if_empty(cli_latest),
            cli_notes: none_if_empty(cli_notes),
        }
    }

    #[test]
    fn config_serializes_exact_image_provider_capabilities() {
        let mut response = sample("", "");
        assert!(serde_json::to_value(&response)
            .unwrap()
            .get("inference_capabilities")
            .is_none());
        response
            .inference_capabilities
            .push(attestor_shared::config::InferenceCapability {
                image: "new-sealed".into(),
                providers: vec!["openai".into()],
                secret_env_versions: vec![1, 2],
                formats: vec![],
            });
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["inference_capabilities"][0]["image"], "new-sealed");
        assert_eq!(value["inference_capabilities"][0]["providers"][0], "openai");
    }

    #[test]
    fn config_serializes_version_fields_present_and_absent() {
        // attestor_version is always present.
        let set = serde_json::to_value(sample("0.1.8", "added: /clear")).unwrap();
        assert_eq!(set["attestor_version"], "9.9.9");
        assert_eq!(set["cli_latest"], "0.1.8");
        assert_eq!(set["cli_notes"], "added: /clear");

        // Unset by the operator → the two hint fields are ABSENT (not null),
        // which is what lets the CLI distinguish "no advertisement" from a
        // stale value.
        let unset = serde_json::to_value(sample("", "")).unwrap();
        assert_eq!(unset["attestor_version"], "9.9.9");
        assert!(
            unset.get("cli_latest").is_none(),
            "cli_latest must be absent when unset"
        );
        assert!(
            unset.get("cli_notes").is_none(),
            "cli_notes must be absent when unset"
        );
    }
}

#[cfg(test)]
mod storage_accounts_tests {
    use super::*;
    use axum::body::Body;
    use attestor_shared::config::StorageAccounts;
    use tower::util::ServiceExt;

    fn accounts() -> StorageAccounts {
        StorageAccounts {
            account_url: "https://account.test".into(),
            signin_domain: "account.test".into(),
            relayer: "https://storage.test".into(),
            payouts: "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b"
                .parse()
                .unwrap(),
            card_micros: StorageAccounts::CARD_MICROS,
        }
    }

    async fn config_of(accounts: Option<StorageAccounts>) -> serde_json::Value {
        let mut state = crate::state::state_for_tests();
        state.cfg.storage_accounts = accounts;
        let response = crate::routes::router(state)
            .oneshot(
                axum::http::Request::get("/config").body(Body::empty()).unwrap(),
            )
            .await
            .unwrap();
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn the_config_names_the_storage_accounts_or_says_nothing() {
        let set = config_of(Some(accounts())).await;
        let storage = &set["storage"];
        assert_eq!(storage["relayer"], "https://storage.test", "{set}");
        assert_eq!(storage["chain_id"], 1, "{set}");
        assert_eq!(storage["account_url"], "https://account.test", "{set}");
        assert_eq!(storage["signin_domain"], "account.test", "{set}");
        assert_eq!(storage["card_micros"], 1_000_000, "{set}");
        assert_eq!(storage["deploy_awaits_card"], true, "{set}");
        assert_eq!(storage["confirm_url"], serde_json::Value::Null, "{set}");
        assert!(
            storage.get("payouts").is_none(),
            "payouts are not a client's business: {storage}"
        );

        let unset = config_of(None).await;
        assert!(
            unset.get("storage").is_none(),
            "absent without the settings: {unset}"
        );
    }
}
