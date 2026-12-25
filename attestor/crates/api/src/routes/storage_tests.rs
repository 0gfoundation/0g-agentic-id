//! The routes of storage paid from a 0G account, called over the router: who
//! may sign, what the message has to ask for, and the one answer every
//! refusal of the storage rules gets.

use super::router;
use crate::state::AppState;
use alloy::primitives::{Address, B256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use attestor_shared::agent_storage::mocks::{MockAgentStorage, StorageCall};
use attestor_shared::agent_storage::{AgentStorage, CardStanding, Offer, StorageError, StorageView, Whose};
use attestor_shared::auth::delegation::{route, DelegationWire, SESSION_PRESET};
use attestor_shared::auth::storage::{storage_message, StorageAct};
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{
    InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
    MockChain, MockSandbox,
};
use attestor_shared::sandbox::eip191_digest;
use attestor_shared::{
    derive_phase, Config, Deployment, DeploymentRepo, SealId, StageStatus,
};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use chrono::Utc;
use serde_json::Value;
use std::sync::Arc;
use tower::util::ServiceExt;

const SEAL: [u8; 32] = [0xaa; 32];
const OFFER: &str = "01a2aca3-50b1-7315-952e-6da267aba852";

fn test_config() -> Config {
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
        clone_gate_addr: None,
        standard_clone_authorizer_addr: None,
        tee_data_verifier_addr: None,
        console_enabled: true,
        console_origins: vec![],
        sandbox_snapshot: "0g-test-sealed".into(),
        sandbox_public_ports: vec![],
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

fn seeded_view() -> StorageView {
    StorageView {
        account: Some("01a2aca3-507e-7766-93af-0bffe322d384".into()),
        state: CardStanding::Active,
        cap_micros: Some(1_000_000),
        used_micros: Some(120_000),
        held_bytes: Some(5_000_000),
        max_bytes: Some(21_474_836_480),
        paid_until: Some(1_800_000_000),
        kept_until: None,
        offers: Some(vec![Offer {
            id: OFFER.into(),
            sponsor_id: "01a2aca3-50b1-7315-952e-6da267aba852".into(),
            cap_micros: 1_000_000,
            expires_at: 1_800_000_000,
        }]),
        needed: Some(true),
    }
}

struct Setup {
    state: AppState,
    owner: PrivateKeySigner,
    holder: PrivateKeySigner,
    seal_id: SealId,
    repo: Arc<InMemoryDeploymentRepo>,
    chain: Arc<MockChain>,
}

fn make_setup(storage: Arc<dyn AgentStorage>) -> Setup {
    let owner = PrivateKeySigner::random();
    let holder = PrivateKeySigner::random();
    let repo = Arc::new(InMemoryDeploymentRepo::new());
    let seal_id = B256::from(SEAL);
    let now = Utc::now();
    repo.seed(Deployment {
        seal_id,
        agent_seal_addr: Address::from([0x22; 20]),
        owner: owner.address(),
        agent_id: None,
        agent_uri: String::new(),
        agent_card: serde_json::Value::Object(Default::default()),
        i_data: Vec::new(),
        framework: None,
        clone_params: None,
        phase: derive_phase(
            &StageStatus::NotStarted,
            &StageStatus::NotStarted,
            &StageStatus::NotStarted,
        ),
        storage_stage: StageStatus::NotStarted,
        mint_stage: StageStatus::NotStarted,
        container_stage: StageStatus::NotStarted,
        sandbox_id: Some("sb-1".into()),
        provisioned_at: None,
        container_record: None,
        provision_deadline: None,
        provision_timeout_reason: None,
        start_seen_at: None,
        last_provision_error: None,
        last_provision_refusal: None,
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
    let chain = Arc::new(MockChain::new());
    let state = AppState {
        providers: Arc::new(
            attestor_shared::provider_registry::MemoryProviderRegistry::default(),
        ),
        cfg: test_config(),
        crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
        chain: chain.clone(),
        sandbox: Arc::new(MockSandbox),
        deployments: repo.clone(),
        credentials: attestor_shared::credentials_repo::in_memory(),
        notify: None,
        idempotency: Arc::new(InMemoryIdempotencyStore::new()),
        jobs: Arc::new(InMemoryJobQueue::new()),
        events: Arc::new(InMemoryEventBus::new()),
        delegations: attestor_shared::auth::delegation_store::in_memory(),
        ways: attestor_shared::mocks::deposit_only(),
        sandbox_grantee: None,
        storage: storage.clone(),
        commits: attestor_shared::commits::InMemoryCommitStore::new(),
    };
    Setup {
        state,
        owner,
        holder,
        seal_id,
        repo,
        chain,
    }
}

/// Owner-auth headers: `signer` signed the storage message of `act`.
fn storage_headers(signer: &PrivateKeySigner, seal: SealId, act: &StorageAct) -> HeaderMap {
    storage_headers_at(signer, seal, act, Utc::now().timestamp())
}

fn storage_headers_at(
    signer: &PrivateKeySigner,
    seal: SealId,
    act: &StorageAct,
    at: i64,
) -> HeaderMap {
    let msg = storage_message(seal, at, act);
    let sig: Vec<u8> = signer
        .sign_hash_sync(&B256::from(eip191_digest(msg.as_bytes())))
        .unwrap()
        .into();
    let mut h = HeaderMap::new();
    h.insert("X-Auth-Message", HeaderValue::from_str(&msg).unwrap());
    h.insert(
        "X-Auth-Signature",
        HeaderValue::from_str(&format!("0x{}", hex::encode(sig))).unwrap(),
    );
    h
}

/// A session record of `owner` for `holder`, with these permissions, both
/// presented with the storage headers.
fn login_headers(
    setup: &Setup,
    permissions: &[&str],
    act: &StorageAct,
) -> HeaderMap {
    let now = Utc::now().timestamp();
    let record = DelegationWire {
        owner: setup.owner.address(),
        holder: setup.holder.address(),
        kind: "session".into(),
        agents: vec![],
        permissions: permissions.iter().map(|p| p.to_string()).collect(),
        expires_at: now + 86_400,
        issued_at: now,
        id: B256::repeat_byte(0xd5),
    };
    let mut h = storage_headers(&setup.holder, setup.seal_id, act);
    let digest = record.signing_hash(1, Address::ZERO).unwrap();
    let record_sig: Vec<u8> = setup
        .owner
        .sign_hash_sync(&digest)
        .unwrap()
        .into();
    let raw = serde_json::to_vec(&record).unwrap();
    h.insert(
        "X-Delegation-Record",
        HeaderValue::from_str(&base64_encode(&raw)).unwrap(),
    );
    h.insert(
        "X-Delegation-Signature",
        HeaderValue::from_str(&format!("0x{}", hex::encode(record_sig))).unwrap(),
    );
    h
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

async fn call(
    state: &AppState,
    method: Method,
    path: &str,
    body: Option<String>,
    headers: HeaderMap,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers.iter() {
        request = request.header(name, value);
    }
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json)
        }
        None => Body::empty(),
    };
    let response = router(state.clone())
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

fn seal_hex() -> String {
    format!("0x{}", hex::encode(SEAL))
}

async fn get_account(state: &AppState, headers: HeaderMap) -> (StatusCode, Value) {
    call(
        state,
        Method::GET,
        &format!("/storage/account?seal_id={}", seal_hex()),
        None,
        headers,
    )
    .await
}

async fn open_account(state: &AppState, headers: HeaderMap) -> (StatusCode, Value) {
    call(
        state,
        Method::POST,
        "/storage/account",
        Some(format!(r#"{{"seal_id":"{}"}}"#, seal_hex())),
        headers,
    )
    .await
}

async fn accept_offer(state: &AppState, offer: &str, headers: HeaderMap) -> (StatusCode, Value) {
    call(
        state,
        Method::POST,
        "/storage/account/accept",
        Some(format!(
            r#"{{"seal_id":"{}","sponsorship":"{offer}"}}"#,
            seal_hex()
        )),
        headers,
    )
    .await
}

#[tokio::test]
async fn the_owner_wallet_reads_opens_and_takes() {
    let storage = MockAgentStorage::new();
    *storage.view.lock().unwrap() = seeded_view();
    let s = make_setup(storage.clone());
    for (act, call) in [
        (&StorageAct::Read, 0u8),
        (&StorageAct::Open, 1),
        (&StorageAct::Accept(OFFER.into()), 2),
    ] {
        let headers = storage_headers(&s.owner, s.seal_id, act);
        let (status, body) = match call {
            0 => get_account(&s.state, headers).await,
            1 => open_account(&s.state, headers).await,
            _ => accept_offer(&s.state, OFFER, headers).await,
        };
        assert_eq!(status, StatusCode::OK, "{act:?}: {body}");
        assert_eq!(body["state"], "active", "{act:?}");
        assert_eq!(body["account"], "01a2aca3-507e-7766-93af-0bffe322d384");
        assert_eq!(body["needed"], true);
    }
    assert_eq!(
        storage.calls(),
        vec![
            StorageCall::Look(s.seal_id, s.owner.address()),
            StorageCall::Open(s.seal_id, s.owner.address()),
            StorageCall::Accept {
                agent: s.seal_id,
                owner: s.owner.address(),
                offer: OFFER.into(),
                wallet_signed: true,
            },
        ]
    );
}

#[tokio::test]
async fn a_settings_login_is_taken_and_the_wallet_did_not_sign() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    for permissions in [
        SESSION_PRESET.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
        vec!["settings"],
    ] {
        let headers = login_headers(&s, &permissions, &StorageAct::Accept(OFFER.into()));
        let (status, body) = accept_offer(&s.state, OFFER, headers).await;
        assert_eq!(status, StatusCode::OK, "{permissions:?}: {body}");
    }
    let calls = storage.calls();
    assert!(
        calls
            .iter()
            .all(|c| matches!(c, StorageCall::Accept { wallet_signed: false, .. })),
        "{calls:?}"
    );
}

#[tokio::test]
async fn a_login_without_settings_and_a_stranger_are_refused() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    for act in [
        StorageAct::Read,
        StorageAct::Open,
        StorageAct::Accept(OFFER.into()),
    ] {
        let headers = login_headers(&s, &["start"], &act);
        let (status, _) = match &act {
            StorageAct::Read => get_account(&s.state, headers).await,
            StorageAct::Open => open_account(&s.state, headers).await,
            StorageAct::Accept(_) => accept_offer(&s.state, OFFER, headers).await,
        };
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{act:?}");

        let stranger = PrivateKeySigner::random();
        let headers = storage_headers(&stranger, s.seal_id, &act);
        let (status, _) = match &act {
            StorageAct::Read => get_account(&s.state, headers).await,
            StorageAct::Open => open_account(&s.state, headers).await,
            StorageAct::Accept(_) => accept_offer(&s.state, OFFER, headers).await,
        };
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{act:?}");
    }
    assert!(storage.calls().is_empty(), "nobody was asked anything");
}

#[tokio::test]
async fn the_former_owner_after_a_sale_is_refused_the_buyer_is_served() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    let buyer = PrivateKeySigner::random();
    s.chain.set_owner_of(buyer.address());
    s.repo
        .set_agent_id(s.seal_id, alloy::primitives::U256::from(7u64))
        .await
        .unwrap();

    let headers = storage_headers(&s.owner, s.seal_id, &StorageAct::Read);
    let (status, _) = get_account(&s.state, headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the seller is refused");

    let headers = storage_headers(&buyer, s.seal_id, &StorageAct::Read);
    let (status, _) = get_account(&s.state, headers).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Look(s.seal_id, buyer.address())]
    );
}

#[tokio::test]
async fn a_message_of_one_route_does_not_serve_another() {
    let s = make_setup(MockAgentStorage::new());
    let stranger = PrivateKeySigner::random();
    for signer in [&s.owner, &stranger] {
        for act in [
            StorageAct::Read,
            StorageAct::Open,
            StorageAct::Accept(OFFER.into()),
        ] {
            let headers = storage_headers(signer, s.seal_id, &act);
            for (route_act, (status, body)) in [
                (
                    &StorageAct::Read,
                    get_account(&s.state, headers.clone()).await,
                ),
                (
                    &StorageAct::Open,
                    open_account(&s.state, headers.clone()).await,
                ),
                (
                    &StorageAct::Accept(OFFER.into()),
                    accept_offer(&s.state, OFFER, headers.clone()).await,
                ),
            ] {
                let expected = if &act != route_act {
                    StatusCode::BAD_REQUEST
                } else if signer == &s.owner {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                };
                assert_eq!(status, expected, "{act:?} at {route_act:?}: {body}");
            }
        }
    }
}

#[tokio::test]
async fn an_old_message_another_seal_and_another_offer_are_refused() {
    let s = make_setup(MockAgentStorage::new());
    let old = storage_headers_at(
        &s.owner,
        s.seal_id,
        &StorageAct::Read,
        Utc::now().timestamp() - 3_600,
    );
    let (status, _) = get_account(&s.state, old).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let other_seal = storage_headers(
        &s.owner,
        B256::repeat_byte(0xbb),
        &StorageAct::Read,
    );
    let (status, _) = get_account(&s.state, other_seal).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let headers = storage_headers(&s.owner, s.seal_id, &StorageAct::Accept(OFFER.into()));
    let (status, _) = accept_offer(&s.state, "another-offer", headers).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_unknown_seal_id_is_404() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    let unknown = B256::repeat_byte(0xee);
    let headers = storage_headers(&s.owner, unknown, &StorageAct::Read);
    let (status, body) = call(
        &s.state,
        Method::GET,
        &format!("/storage/account?seal_id=0x{}", hex::encode(unknown.0)),
        None,
        headers,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(storage.calls().is_empty());
}

#[tokio::test]
async fn an_owner_that_cannot_be_read_is_503_on_the_new_routes() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    s.chain.set_owner_of_failure(true);
    s.repo
        .set_agent_id(s.seal_id, alloy::primitives::U256::from(7u64))
        .await
        .unwrap();
    for act in [
        StorageAct::Read,
        StorageAct::Open,
        StorageAct::Accept(OFFER.into()),
    ] {
        let headers = storage_headers(&s.owner, s.seal_id, &act);
        let (status, _) = match &act {
            StorageAct::Read => get_account(&s.state, headers).await,
            StorageAct::Open => open_account(&s.state, headers).await,
            StorageAct::Accept(_) => accept_offer(&s.state, OFFER, headers).await,
        };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{act:?}");
    }
    assert!(storage.calls().is_empty());
}

#[tokio::test]
async fn without_storage_from_0g_accounts_every_route_says_it_is_off() {
    let s = make_setup(Arc::new(attestor_shared::agent_storage::NoStorage));
    let headers = storage_headers(&s.owner, s.seal_id, &StorageAct::Read);
    let (status, body) = get_account(&s.state, headers).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "storage_off");
    assert_eq!(
        body["error"]["message"],
        attestor_shared::agent_storage::StorageError::Off.to_string()
    );
}

#[test]
fn the_three_routes_are_in_the_route_table() {
    let names: Vec<(&str, &str)> = route::TABLE
        .iter()
        .map(|(name, permission)| (*name, permission.as_str()))
        .collect();
    for name in [
        "GET /storage/account",
        "POST /storage/account",
        "POST /storage/account/accept",
    ] {
        assert!(
            names.contains(&(name, route::SETTINGS.as_str())),
            "{name} is served with the settings permission"
        );
    }
}

#[tokio::test]
async fn every_refusal_of_the_storage_rules_has_its_answer() {
    let refused_view = StorageView {
        account: Some("01a2aca3-507e-7766-93af-0bffe322d384".into()),
        state: CardStanding::Ending,
        cap_micros: Some(1_000_000),
        used_micros: None,
        held_bytes: Some(5_000_000),
        max_bytes: Some(21_474_836_480),
        paid_until: Some(1_800_000_000),
        kept_until: Some(1_800_864_000),
        offers: Some(Vec::new()),
        needed: Some(true),
    };
    let errors: Vec<StorageError> = vec![
        StorageError::CardMissing(CardStanding::None),
        StorageError::Refused {
            whose: Whose::Own,
            reason: "sponsor_cap".into(),
            resets_at: Some(1_800_000_000),
        },
        StorageError::NoSuchOffer,
        StorageError::WalletNeeded,
        StorageError::CardRefused {
            reason: "sponsor_unfunded".into(),
            now: Box::new(refused_view),
        },
        StorageError::NoticesRefused("the code is not right".into()),
        StorageError::Busy,
        StorageError::NotReady,
        StorageError::Off,
        StorageError::Unavailable("not at the moment".into()),
    ];
    let expected: Vec<(StatusCode, &str)> = vec![
        (StatusCode::PAYMENT_REQUIRED, "storage_card_missing"),
        (StatusCode::PAYMENT_REQUIRED, "storage_refused"),
        (StatusCode::NOT_FOUND, "no_such_offer"),
        (StatusCode::FORBIDDEN, "wallet_signature_needed"),
        (StatusCode::CONFLICT, "card_refused"),
        (StatusCode::CONFLICT, "notices_refused"),
        (StatusCode::CONFLICT, "storage_busy"),
        (StatusCode::SERVICE_UNAVAILABLE, "storage_not_ready"),
        (StatusCode::NOT_FOUND, "storage_off"),
        (StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable"),
    ];
    for (mut error, (status, code)) in errors.into_iter().zip(expected) {
        let message = error.to_string();
        let storage = MockAgentStorage::new();
        storage.refuse("look", error.clone());
        let s = make_setup(storage);
        let headers = storage_headers(&s.owner, s.seal_id, &StorageAct::Read);
        let (got, body) = get_account(&s.state, headers).await;
        assert_eq!(got, status, "{error:?}: {body}");
        assert_eq!(body["error"]["code"], code, "{error:?}: {body}");
        assert_eq!(body["error"]["message"], message, "{error:?}");
        match &error {
            StorageError::CardMissing(standing) => assert_eq!(
                body["state"],
                serde_json::to_value(standing).unwrap(),
                "{error:?}"
            ),
            StorageError::Refused { reason, resets_at, .. } => {
                assert_eq!(body["reason"], *reason, "{error:?}");
                assert_eq!(body["resets_at"], serde_json::to_value(resets_at).unwrap());
                assert_eq!(body["whose"], "own", "{error:?}");
            }
            StorageError::CardRefused { reason, now } => {
                assert_eq!(body["reason"], *reason, "{error:?}");
                assert_eq!(body["storage"], serde_json::to_value(&**now).unwrap());
            }
            StorageError::NoticesRefused(_) => assert_eq!(body["reason"], "the code is not right"),
            _ => {}
        }
    }
}

#[tokio::test]
async fn a_refusal_about_another_agents_account_names_it() {
    let storage = MockAgentStorage::new();
    storage.refuse(
        "look",
        StorageError::Refused {
            whose: Whose::Agent(B256::repeat_byte(0xbb)),
            reason: "stop".into(),
            resets_at: None,
        },
    );
    let s = make_setup(storage);
    let headers = storage_headers(&s.owner, s.seal_id, &StorageAct::Read);
    let (status, body) = get_account(&s.state, headers).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{body}");
    assert_eq!(body["whose"], format!("0x{}", hex::encode([0xbb; 32])));
    assert_eq!(body["resets_at"], serde_json::Value::Null);
}
