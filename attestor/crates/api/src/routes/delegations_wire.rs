use crate::routes::delegations::{
    freeze_now, list, register, revoke, revoke_all, revoked, OwnerParams, RegisterRequest,
    RevokeAllRequest, RevokeRequest, RevokedParams,
};
use crate::state::AppState;
use alloy::primitives::{Address, B256};
use attestor_shared::auth::delegation::DelegationWire;
use attestor_shared::auth::delegation_store::in_memory;
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{
    InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
    MockChain, MockSandbox,
};
use attestor_shared::{Config, Deployment, SealId, StageStatus};
use alloy::signers::local::PrivateKeySigner;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::Json;
use chrono::{TimeZone, Utc};
use std::sync::Arc;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../docs/delegation-vectors.json"
);

fn vectors() -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(VECTORS_PATH).expect("shared vectors"))
        .expect("shared vectors are JSON")
}

fn route<'a>(vectors: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    let r = vectors["wire"]["routes"]
        .as_array()
        .expect("a wire section with routes")
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("wire route {name} is pinned in the vectors"));
    assert_eq!(
        vectors["wire"]["auth_window_seconds"],
        crate::routes::delegations::AUTH_WINDOW_SECS,
        "the pinned auth window is the attestor's"
    );
    let mut pinned: Vec<&str> = r["headers"]
        .as_object()
        .expect("the wire section pins the headers")
        .keys()
        .map(|k| k.as_str())
        .collect();
    pinned.retain(|h| vectors["wire"]["delegation_headers"].get(*h).is_none());
    pinned.sort_unstable();
    let expected: Vec<&str> = if r["auth_message_format"].is_null() {
        Vec::new()
    } else {
        vectors["wire"]["auth_headers"]
            .as_array()
            .expect("the wire section pins the auth headers")
            .iter()
            .map(|h| h.as_str().expect("header names are text"))
            .collect()
    };
    assert_eq!(
        pinned, expected,
        "a route carries exactly the auth headers on top of the delegation headers"
    );
    r
}

struct FrozenNow(i64);

impl FrozenNow {
    fn at(vectors: &serde_json::Value) -> Self {
        let ts = vectors["wire"]["now"].as_i64().expect("wire now");
        freeze_now(ts);
        Self(ts)
    }
}

impl Drop for FrozenNow {
    fn drop(&mut self) {
        freeze_now(0);
    }
}

fn state_with_vectors_domain(
    delegations: Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
    vectors: &serde_json::Value,
) -> AppState {
    state_with(
        delegations,
        vectors,
        Arc::new(InMemoryDeploymentRepo::new()),
    )
}

fn state_with(
    delegations: Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
    vectors: &serde_json::Value,
    repo: Arc<InMemoryDeploymentRepo>,
) -> AppState {
    let now = Utc::now();
    let mut cfg = config_stub();
    cfg.chain_id = vectors["domain"]["chain_id"]
        .as_u64()
        .expect("vector chain id");
    cfg.agentic_id_addr = vectors["domain"]["verifying_contract"]
        .as_str()
        .expect("vector contract")
        .parse()
        .expect("vector contract address");
    let vector_owner: Address = vectors["keys"]["owner"]
        .as_str()
        .expect("vector owner address")
        .parse()
        .expect("vector owner address parses");
    repo.seed(Deployment {
        seal_id: SealId::repeat_byte(1),
        agent_seal_addr: Address::repeat_byte(3),
        owner: Address::repeat_byte(9),
        agent_id: None,
        agent_uri: String::new(),
        agent_card: serde_json::Value::Object(Default::default()),
        i_data: Vec::new(),
        framework: None,
        clone_params: None,
        phase: attestor_shared::DeploymentPhase::Deploying,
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
    });
    repo.seed(Deployment {
        seal_id: SealId::repeat_byte(4),
        agent_seal_addr: Address::repeat_byte(3),
        owner: vector_owner,
        agent_id: None,
        agent_uri: String::new(),
        agent_card: serde_json::Value::Object(Default::default()),
        i_data: Vec::new(),
        framework: None,
        clone_params: None,
        phase: attestor_shared::DeploymentPhase::Deploying,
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
    });
    AppState {
        providers: Arc::new(attestor_shared::provider_registry::MemoryProviderRegistry::default()),
        cfg,
        crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
        chain: Arc::new(MockChain::new()),
        sandbox: Arc::new(MockSandbox),
        deployments: repo.clone(),
        credentials: attestor_shared::credentials_repo::in_memory(),
        notify: None,
        idempotency: Arc::new(InMemoryIdempotencyStore::new()),
        jobs: Arc::new(InMemoryJobQueue::new()),
        events: Arc::new(InMemoryEventBus::new()),
        delegations,
        ways: attestor_shared::mocks::deposit_only(),
        sandbox_grantee: None,
        storage: Arc::new(attestor_shared::agent_storage::NoStorage),
        commits: attestor_shared::commits::InMemoryCommitStore::new(),
        first_data: attestor_shared::first_data::InMemoryFirstData::new(),
    }
}

fn config_stub() -> Config {
    Config {
        chain_rpc: "http://localhost:0".into(),
        chain_id: 1,
        agentic_id_addr: Address::ZERO,
        canonical_addr: Address::ZERO,
        tapp_registry_addr: Address::ZERO,
        storage_indexer: "indexer".into(),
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
        standard_clone_authorizer_addr: None,
        tee_data_verifier_addr: None,
        clone_gate_addr: None,
        console_enabled: true,
        console_origins: vec![],
        secret_env_enabled: false,
        pq_keys_enabled: false,
        pq_data_keys_enabled: false,
        cli_latest: String::new(),
        cli_notes: String::new(),
        releases_file: String::new(),
        frameworks: vec![attestor_shared::Framework {
            name: "0g-harness".into(),
            image: None,
        }],
        sandbox_snapshot: "0g-test-sealed".into(),
        sandbox_public_ports: vec![],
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

fn headers_of(route: &serde_json::Value) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (name, value) in route["headers"]
        .as_object()
        .expect("the wire section pins the headers")
    {
        h.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value.as_str().expect("header values are text")).unwrap(),
        );
    }
    h
}

fn query_of(route: &serde_json::Value, key: &str) -> String {
    let path = route["path"]
        .as_str()
        .expect("the wire section pins the path");
    let query = path.split('?').nth(1).expect("the path carries a query");
    query
        .split('&')
        .find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == key).then_some(v.to_string())
        })
        .unwrap_or_else(|| panic!("query {key} is in the pinned path"))
}

async fn seeded_case_record(
    delegations: &Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
    vectors: &serde_json::Value,
) {
    let case = vectors["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["name"] == "allow_session_all_agents")
        .expect("the pinned case");
    let record: DelegationWire =
        serde_json::from_value(case["record"].clone()).expect("case record");
    let signature = hex::decode(
        case["signature"]
            .as_str()
            .expect("case signature")
            .trim_start_matches("0x"),
    )
    .expect("case signature hex");
    let at = Utc
        .timestamp_opt(1765852000, 0)
        .single()
        .expect("fixed seed time");
    delegations
        .record_seen(&record, &signature, at)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_owner_lists_with_the_pinned_wire_request() {
    let v = vectors();
    let _frozen = FrozenNow::at(&v);
    let delegations = in_memory();
    seeded_case_record(&delegations, &v).await;
    let state = state_with_vectors_domain(delegations.clone(), &v);
    let r = route(&v, "list_owner");
    let owner = query_of(r, "owner");
    let actual = list(State(state), Query(OwnerParams { owner }), headers_of(r))
        .await
        .unwrap()
        .0;
    assert_eq!(
        actual, r["response"],
        "GET /delegations drifted from the pinned response"
    );
}

#[tokio::test]
async fn the_owner_registers_with_the_pinned_wire_request() {
    let v = vectors();
    let _frozen = FrozenNow::at(&v);
    let delegations = in_memory();
    let repo = Arc::new(InMemoryDeploymentRepo::new());
    let vector_owner: Address = v["keys"]["owner"]
        .as_str()
        .expect("vector owner address")
        .parse()
        .expect("vector owner address parses");
    let repo = Arc::new(InMemoryDeploymentRepo::new());
    let now = Utc::now();
    repo.seed(Deployment {
        seal_id: SealId::repeat_byte(7),
        agent_seal_addr: Address::repeat_byte(3),
        owner: vector_owner,
        agent_id: None,
        agent_uri: String::new(),
        agent_card: serde_json::Value::Object(Default::default()),
        i_data: Vec::new(),
        framework: None,
        clone_params: None,
        phase: attestor_shared::DeploymentPhase::Deploying,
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
    });
    let state = state_with(delegations.clone(), &v, repo);
    let r = route(&v, "register");
    let body: RegisterRequest =
        serde_json::from_value(r["body"].clone()).expect("pinned register body");
    let actual = register(State(state), HeaderMap::new(), Json(body))
        .await
        .unwrap()
        .0;
    assert_eq!(
        actual, r["response"],
        "POST /delegations drifted from the pinned response"
    );
    let again = serde_json::from_value::<RegisterRequest>(r["body"].clone()).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-auth-message"),
        HeaderValue::from_static("0GDelegations:16602:0x5bb5000000000000000000000000000000000001:0xBd897102a8C2AE0D883F51648eEa5F17Bbef819A:1765855000"),
    );
    let err = register(
        State(state_with_vectors_domain(delegations.clone(), &v)),
        headers,
        Json(again),
    )
    .await
    .err()
    .expect("registration never carries auth headers");
    assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_pinned_no_deployment_refusal_matches_the_register_entry() {
    let v = vectors();
    let delegations = in_memory();
    let state = state_with_vectors_domain(delegations, &v);
    let r = route(&v, "register");
    let pinned = &r["refusals"]
        .as_array()
        .expect("the register entry pins its refusals")[0];
    let owner = PrivateKeySigner::random();
    let holder = PrivateKeySigner::random();
    let record = DelegationWire {
        owner: owner.address(),
        holder: holder.address(),
        kind: "session".into(),
        agents: vec![],
        permissions: vec!["status".into()],
        expires_at: Utc::now().timestamp() + 86_400,
        issued_at: Utc::now().timestamp(),
        id: B256::repeat_byte(0x56),
    };
    let err = register(State(state), HeaderMap::new(), Json(RegisterRequest {
        record: serde_json::value::RawValue::from_string(serde_json::to_string(&record).unwrap())
            .unwrap(),
        signature: format!("0x{}", hex::encode(delegation_sig(&record, &owner, &v))),
    }))
    .await
    .err()
    .expect("an owner with no deployment registers nothing");
    assert_eq!(err.status, axum::http::StatusCode::from_u16(pinned["status"].as_u64().unwrap() as u16).unwrap());
    assert_eq!(err.code, pinned["body"]["error"]["code"].as_str().unwrap());
    assert_eq!(err.message, pinned["body"]["error"]["message"].as_str().unwrap());
}

fn delegation_sig(record: &DelegationWire, owner: &PrivateKeySigner, v: &serde_json::Value) -> Vec<u8> {
    use alloy::signers::SignerSync;
    let digest = record
        .signing_hash(
            v["domain"]["chain_id"].as_u64().unwrap(),
            v["domain"]["verifying_contract"].as_str().unwrap().parse().unwrap(),
        )
        .unwrap();
    owner.sign_hash_sync(&digest).unwrap().into()
}

#[tokio::test]
async fn the_owner_revokes_with_the_pinned_wire_request() {
    let v = vectors();
    let _frozen = FrozenNow::at(&v);
    let delegations = in_memory();
    let state = state_with_vectors_domain(delegations.clone(), &v);
    let r = route(&v, "revoke_owner");
    let body: RevokeRequest =
        serde_json::from_value(r["body"].clone()).expect("pinned revoke body");
    let actual = revoke(State(state), headers_of(r), Json(body))
        .await
        .unwrap()
        .0;
    assert_eq!(
        actual, r["response"],
        "POST /delegations/revoke drifted from the pinned response"
    );
}

#[tokio::test]
async fn the_holder_revokes_its_own_record_with_the_pinned_wire_request() {
    let v = vectors();
    let _frozen = FrozenNow::at(&v);
    let delegations = in_memory();
    let state = state_with_vectors_domain(delegations.clone(), &v);
    let r = route(&v, "revoke_holder");
    let body: RevokeRequest =
        serde_json::from_value(r["body"].clone()).expect("pinned revoke body");
    let actual = revoke(State(state), headers_of(r), Json(body))
        .await
        .unwrap()
        .0;
    assert_eq!(actual, r["response"]);
    let id: B256 = serde_json::from_value(r["body"]["id"].clone()).unwrap();
    let record_owner: Address = r["body"]["owner"]
        .as_str()
        .expect("pinned revoke body owner")
        .parse()
        .expect("pinned revoke body owner parses");
    assert!(
        delegations
            .get(record_owner, id)
            .await
            .unwrap()
            .expect("revoked row")
            .revoked,
        "the holder's own pinned revoke removed the record"
    );
}

#[tokio::test]
async fn revoke_all_once_with_the_pinned_wire_request_then_refuses_the_replay() {
    let v = vectors();
    let _frozen = FrozenNow::at(&v);
    let delegations = in_memory();
    let state = state_with_vectors_domain(delegations.clone(), &v);
    let r = route(&v, "revoke_all");
    let body: RevokeAllRequest =
        serde_json::from_value(r["body"].clone()).expect("pinned revoke-all body");
    let actual = revoke_all(
        State(state.clone()),
        headers_of(r),
        Json(serde_json::from_value::<RevokeAllRequest>(r["body"].clone()).unwrap()),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(actual, r["response"]);
    let err = revoke_all(
        State(state.clone()),
        headers_of(r),
        Json(serde_json::from_value::<RevokeAllRequest>(r["body"].clone()).unwrap()),
    )
    .await
    .err()
    .expect("the pinned request replays to a refusal");
    assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
    let restarted = state_with_vectors_domain(delegations.clone(), &v);
    let err = revoke_all(State(restarted), headers_of(r), Json(body))
        .await
        .err()
        .expect("the watermark survives a restart");
    assert_eq!(err.status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(actual["session_cutoff"], r["response"]["session_cutoff"]);
}

#[tokio::test]
async fn revoked_is_public_with_the_pinned_wire_request() {
    let v = vectors();
    let _frozen = FrozenNow::at(&v);
    let delegations = in_memory();
    seeded_case_record(&delegations, &v).await;
    let state = state_with_vectors_domain(delegations.clone(), &v);
    let revoke_r = route(&v, "revoke_owner");
    revoke(
        State(state.clone()),
        headers_of(revoke_r),
        Json(serde_json::from_value::<RevokeRequest>(revoke_r["body"].clone()).unwrap()),
    )
    .await
    .unwrap();
    let sessions_r = route(&v, "revoke_all");
    revoke_all(
        State(state.clone()),
        headers_of(sessions_r),
        Json(serde_json::from_value::<RevokeAllRequest>(sessions_r["body"].clone()).unwrap()),
    )
    .await
    .unwrap();
    let r = route(&v, "revoked");
    let actual = revoked(
        State(state),
        Query(RevokedParams {
            owner: query_of(r, "owner"),
            since: query_of(r, "since"),
            seal: None,
        }),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(actual, r["response"]);
}

#[test]
fn the_pinned_wire_signatures_are_made_with_the_vector_keys() {
    use alloy::primitives::keccak256;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::sandbox::eip191_digest;
    fn role_key(label: &str, role: &str, v: &serde_json::Value) -> PrivateKeySigner {
        let key = PrivateKeySigner::from_bytes(&alloy::primitives::B256::from(
            keccak256(label.as_bytes()).0,
        ))
        .unwrap();
        assert_eq!(
            format!("{:#x}", key.address()),
            v["keys"][role].as_str().unwrap().to_ascii_lowercase(),
            "the vector {role} key is keccak256 of its role label"
        );
        key
    }
    let v = vectors();
    let owner = role_key("AgentDNA delegation owner test key", "owner", &v);
    let holder = role_key("AgentDNA delegation holder test key", "holder", &v);
    for r in v["wire"]["routes"].as_array().unwrap() {
        let Some(msg) = r["headers"]["X-Auth-Message"].as_str() else {
            continue;
        };
        let key = if r["name"] == "revoke_holder" { &holder } else { &owner };
        let sig: Vec<u8> = key
            .sign_hash_sync(&alloy::primitives::B256::from(eip191_digest(msg.as_bytes())))
            .unwrap()
            .into();
        assert_eq!(
            r["headers"]["X-Auth-Signature"].as_str().unwrap(),
            format!("0x{}", hex::encode(&sig)),
            "the pinned signature of {} is made with the vector keys",
            r["name"]
        );
    }
}
