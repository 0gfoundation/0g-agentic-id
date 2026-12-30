//! The routes of storage paid from a 0G account, called over the router: who
//! may sign, what the message has to ask for, and the one answer every
//! refusal of the storage rules gets.

use super::router;
use crate::state::AppState;
use alloy::primitives::{Address, B256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use attestor_shared::agent_storage::mocks::{MockAgentStorage, StorageCall};
use attestor_shared::agent_storage::{
    AgentStorage, CardStanding, FileAhead, FileToRead, Offer, StorageAccess, StorageError,
    StorageView, StoredFile, Whose,
};
use attestor_shared::auth::delegation::{route, DelegationWire, SESSION_PRESET};
use attestor_shared::auth::status::{binding_hash, BootAuthorization};
use attestor_shared::auth::storage::{storage_message, StorageAct};
use attestor_shared::broker_mocks::{
    account_way, BrokerCall, MockBroker, MockProviders, BROKER_APP, BROKER_SIGNER,
};
use attestor_shared::config::SandboxBroker;
use attestor_shared::crypto::RealCrypto;
use attestor_shared::mocks::{
    deployment_fixture, signed_envelope_for, signed_envelope_full, signed_request,
    InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore, InMemoryJobQueue,
    MockChain, MockSandbox,
};
use attestor_shared::sandbox::eip191_digest;
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
use attestor_shared::AgentId;
use attestor_shared::{derive_phase, Config, Deployment, DeploymentRepo, SealId, StageStatus};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use chrono::Utc;
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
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
    jobs: Arc<InMemoryJobQueue>,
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
    let jobs = Arc::new(InMemoryJobQueue::new());
    let state = AppState {
        providers: Arc::new(attestor_shared::provider_registry::MemoryProviderRegistry::default()),
        cfg: test_config(),
        crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
        chain: chain.clone(),
        sandbox: Arc::new(MockSandbox),
        deployments: repo.clone(),
        credentials: attestor_shared::credentials_repo::in_memory(),
        notify: None,
        idempotency: Arc::new(InMemoryIdempotencyStore::new()),
        jobs: jobs.clone(),
        events: Arc::new(InMemoryEventBus::new()),
        delegations: attestor_shared::auth::delegation_store::in_memory(),
        ways: attestor_shared::mocks::deposit_only(),
        sandbox_grantee: None,
        storage: storage.clone(),
        commits: attestor_shared::commits::InMemoryCommitStore::new(),
        first_data: attestor_shared::first_data::InMemoryFirstData::new(),
    };
    Setup {
        state,
        owner,
        holder,
        seal_id,
        repo,
        chain,
        jobs,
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
fn login_headers(setup: &Setup, permissions: &[&str], act: &StorageAct) -> HeaderMap {
    record_headers(setup, "session", &[], permissions, act)
}

fn record_headers(
    setup: &Setup,
    kind: &str,
    agents: &[SealId],
    permissions: &[&str],
    act: &StorageAct,
) -> HeaderMap {
    let now = Utc::now().timestamp();
    let record = DelegationWire {
        owner: setup.owner.address(),
        holder: setup.holder.address(),
        kind: kind.into(),
        agents: agents.iter().map(|seal| format!("{seal:#x}")).collect(),
        permissions: permissions.iter().map(|p| p.to_string()).collect(),
        expires_at: now + 86_400,
        issued_at: now,
        id: B256::repeat_byte(0xd5),
    };
    let mut h = storage_headers(&setup.holder, setup.seal_id, act);
    let digest = record.signing_hash(1, Address::ZERO).unwrap();
    let record_sig: Vec<u8> = setup.owner.sign_hash_sync(&digest).unwrap().into();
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
        SESSION_PRESET
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>(),
        vec!["settings"],
    ] {
        let headers = login_headers(&s, &permissions, &StorageAct::Accept(OFFER.into()));
        let (status, body) = accept_offer(&s.state, OFFER, headers).await;
        assert_eq!(status, StatusCode::OK, "{permissions:?}: {body}");
    }
    let calls = storage.calls();
    assert!(
        calls.iter().all(|c| matches!(
            c,
            StorageCall::Accept {
                wallet_signed: false,
                ..
            }
        )),
        "{calls:?}"
    );
}

async fn ask(state: &AppState, act: &StorageAct, headers: HeaderMap) -> (StatusCode, Value) {
    match act {
        StorageAct::Read => get_account(state, headers).await,
        StorageAct::Open => open_account(state, headers).await,
        StorageAct::Accept(offer) => accept_offer(state, offer, headers).await,
    }
}

fn every_act() -> [StorageAct; 3] {
    [
        StorageAct::Read,
        StorageAct::Open,
        StorageAct::Accept(OFFER.into()),
    ]
}

/// An application that the owner lets change this agent's settings acts for
/// them here too, and is told apart from their wallet.
#[tokio::test]
async fn an_application_with_settings_reads_opens_and_takes_for_the_owner() {
    let storage = MockAgentStorage::new();
    *storage.view.lock().unwrap() = seeded_view();
    let s = make_setup(storage.clone());
    let other = B256::repeat_byte(0xbb);
    for act in every_act() {
        let agents = [other, s.seal_id];
        let headers = record_headers(&s, "operator", &agents, &["settings"], &act);
        let (status, body) = ask(&s.state, &act, headers).await;
        assert_eq!(status, StatusCode::OK, "{act:?}: {body}");
        assert_eq!(body["state"], "active", "{act:?}");
    }
    let (seal, owner) = (s.seal_id, s.owner.address());
    assert_eq!(
        storage.calls(),
        vec![
            StorageCall::Look(seal, owner),
            StorageCall::Open(seal, owner),
            StorageCall::Accept {
                agent: seal,
                owner,
                offer: OFFER.into(),
                wallet_signed: false,
            },
        ]
    );
}

#[tokio::test]
async fn an_application_without_settings_or_for_other_agents_is_refused() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    let every_other = ["start", "stop", "status", "session", "logs", "merge"];
    let another = [B256::repeat_byte(0xbb)];
    for act in every_act() {
        for (agents, permissions, why) in [
            (&[s.seal_id][..], &every_other[..], "missing_permission"),
            (&another[..], &["settings"][..], "agent_out_of_scope"),
            (&[][..], &["settings"][..], "empty_agents_operator"),
        ] {
            let headers = record_headers(&s, "operator", agents, permissions, &act);
            let (status, body) = ask(&s.state, &act, headers).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{act:?} {why}: {body}");
            assert_eq!(body["error"]["code"], why, "{act:?}: {body}");
        }
    }
    assert!(storage.calls().is_empty(), "{:?}", storage.calls());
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

    let other_seal = storage_headers(&s.owner, B256::repeat_byte(0xbb), &StorageAct::Read);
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
        StorageError::CardMissing(CardStanding::Waiting),
        StorageError::CardMissing(CardStanding::Active),
        StorageError::CardMissing(CardStanding::Other),
        StorageError::CardMissing(CardStanding::Ending),
        StorageError::CardMissing(CardStanding::Unpaid),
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
        (StatusCode::PAYMENT_REQUIRED, "storage_card_missing"),
        (StatusCode::PAYMENT_REQUIRED, "storage_card_missing"),
        (StatusCode::PAYMENT_REQUIRED, "storage_card_missing"),
        (StatusCode::PAYMENT_REQUIRED, "storage_card_missing"),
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
            StorageError::Refused {
                reason, resets_at, ..
            } => {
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

// ── what is asked before a sandbox is made or started ───────────────────

fn priv_of(signer: &PrivateKeySigner) -> [u8; 32] {
    signer.to_bytes().0
}

fn seed_boot(s: &Setup) {
    s.repo.boot_authorizations.lock().unwrap().insert(
        s.seal_id,
        BootAuthorization {
            generation: 1,
            ticket_hash: [9u8; 32],
            ticket_issued_at: Some(Utc::now().timestamp()),
            enabled: false,
            started_at: 0,
            owner: Some(s.owner.address()),
            sandbox_id: Some("sb-1".into()),
            container_pubkey: None,
            operator: None,
            operator_version: None,
        },
    );
}

fn lifecycle_body(
    seal: SealId,
    signer: &PrivateKeySigner,
    action: &str,
    resource: &str,
    framework: Option<&str>,
) -> String {
    let env = signed_envelope_for(&priv_of(signer), action, resource);
    serde_json::to_string(&attestor_shared::LifecycleRequest {
        seal_id: seal,
        owner: env.wallet_address,
        sandbox_envelope: env,
        framework: framework.map(str::to_owned),
    })
    .unwrap()
}

async fn owner_start(s: &Setup, action: &str, framework: Option<&str>) -> (StatusCode, Value) {
    let resource = if action == "create" { "" } else { "sb-1" };
    call(
        &s.state,
        Method::POST,
        "/start",
        Some(lifecycle_body(
            s.seal_id, &s.owner, action, resource, framework,
        )),
        HeaderMap::new(),
    )
    .await
}

fn refused_create_refusal() -> StorageError {
    StorageError::CardMissing(CardStanding::None)
}

#[tokio::test]
async fn a_create_refused_by_storage_leaves_no_trace() {
    let storage = MockAgentStorage::new();
    storage.refuse("ready", refused_create_refusal());
    let s = make_setup(storage.clone());
    let (status, body) = owner_start(&s, "create", Some("0g-harness")).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{body}");
    assert_eq!(body["error"]["code"], "storage_card_missing", "{body}");
    assert!(s.jobs.submitted.lock().unwrap().is_empty());
    assert_eq!(
        s.repo.get(s.seal_id).await.unwrap().unwrap().framework,
        None,
        "no framework is written"
    );
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, s.owner.address())]
    );
}

#[tokio::test]
async fn a_start_refused_by_storage_leaves_no_trace() {
    let storage = MockAgentStorage::new();
    storage.refuse(
        "ready_to_resume",
        StorageError::Refused {
            whose: Whose::Own,
            reason: "sponsor_cap".into(),
            resets_at: None,
        },
    );
    let s = make_setup(storage.clone());
    seed_boot(&s);
    let (status, body) = owner_start(&s, "start", None).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{body}");
    assert_eq!(body["error"]["code"], "storage_refused", "{body}");
    assert!(s.jobs.submitted.lock().unwrap().is_empty());
    assert_eq!(
        storage.calls(),
        vec![StorageCall::ReadyToResume(s.seal_id, s.owner.address())],
        "its container is there already"
    );
}

#[tokio::test]
async fn a_reset_refused_by_storage_leaves_no_trace() {
    let storage = MockAgentStorage::new();
    storage.refuse("ready", refused_create_refusal());
    let s = make_setup(storage.clone());
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/reset",
        Some(lifecycle_body(
            s.seal_id,
            &s.owner,
            "create",
            "",
            Some("0g-harness"),
        )),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{body}");
    assert_eq!(body["error"]["code"], "storage_card_missing", "{body}");
    assert!(s.jobs.submitted.lock().unwrap().is_empty());
    assert_eq!(
        s.repo.get(s.seal_id).await.unwrap().unwrap().framework,
        None
    );
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, s.owner.address())]
    );
}

#[tokio::test]
async fn a_retry_that_makes_a_sandbox_is_refused_and_leaves_no_trace() {
    let storage = MockAgentStorage::new();
    storage.refuse("ready", refused_create_refusal());
    let s = make_setup(storage.clone());
    {
        let mut rows = s.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&s.seal_id).unwrap();
        d.container_stage = StageStatus::Failed {
            at: Utc::now(),
            reason: "it stopped".into(),
        };
    }
    let env = signed_envelope_for(&priv_of(&s.owner), "create", "");
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/retry",
        Some(
            serde_json::to_string(&attestor_shared::RetryRequest {
                seal_id: s.seal_id,
                owner: env.wallet_address,
                sandbox_envelope: Some(env),
            })
            .unwrap(),
        ),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{body}");
    assert_eq!(body["error"]["code"], "storage_card_missing", "{body}");
    assert!(s.jobs.submitted.lock().unwrap().is_empty());
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, s.owner.address())]
    );
}

#[tokio::test]
async fn a_retry_that_makes_a_sandbox_asks_the_chains_owner() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    let buyer = PrivateKeySigner::random();
    s.chain.set_owner_of(buyer.address());
    s.repo
        .set_agent_id(s.seal_id, alloy::primitives::U256::from(7u64))
        .await
        .unwrap();
    {
        let mut rows = s.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&s.seal_id).unwrap();
        d.container_stage = StageStatus::Failed {
            at: Utc::now(),
            reason: "it stopped".into(),
        };
    }
    let env = signed_envelope_for(&priv_of(&buyer), "create", "");
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/retry",
        Some(
            serde_json::to_string(&attestor_shared::RetryRequest {
                seal_id: s.seal_id,
                owner: buyer.address(),
                sandbox_envelope: Some(env),
            })
            .unwrap(),
        ),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, buyer.address())],
        "the row still names the former owner; the card asked for is the buyer's"
    );
}

#[tokio::test]
async fn a_retry_that_only_resumes_asks_nothing_of_storage() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    {
        let mut rows = s.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&s.seal_id).unwrap();
        d.container_stage = StageStatus::Confirmed { at: Utc::now() };
        d.storage_stage = StageStatus::Confirmed { at: Utc::now() };
    }
    let env = signed_envelope_for(&priv_of(&s.owner), "create", "");
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/retry",
        Some(
            serde_json::to_string(&attestor_shared::RetryRequest {
                seal_id: s.seal_id,
                owner: env.wallet_address,
                sandbox_envelope: Some(env),
            })
            .unwrap(),
        ),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(storage.calls().is_empty(), "{:?}", storage.calls());
}

#[tokio::test]
async fn storage_is_asked_about_the_chains_owner_not_the_row() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    let buyer = PrivateKeySigner::random();
    s.chain.set_owner_of(buyer.address());
    s.repo
        .set_agent_id(s.seal_id, alloy::primitives::U256::from(7u64))
        .await
        .unwrap();
    let (status, body) = owner_start_fresh(&s, &buyer).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, buyer.address())],
        "the row still names the former owner; the card asked for is the buyer's"
    );
}

async fn owner_start_fresh(s: &Setup, signer: &PrivateKeySigner) -> (StatusCode, Value) {
    call(
        &s.state,
        Method::POST,
        "/start",
        Some(lifecycle_body(s.seal_id, signer, "create", "", None)),
        HeaderMap::new(),
    )
    .await
}

#[tokio::test]
async fn an_operator_paying_for_the_sandbox_is_asked_for_the_owners_card() {
    // Li owns the agent; an operator starts it and pays for the sandbox
    // itself. The card demanded is Li's, never the operator's.
    let storage = MockAgentStorage::new();
    storage.refuse("ready_to_resume", refused_create_refusal());
    let mut s = make_setup(storage.clone());
    seed_boot(&s);
    let grantee = attestor_shared::sandbox::AdminSigner::from_priv([0x77; 32])
        .unwrap()
        .address();
    let sandbox = Arc::new(attestor_shared::mocks::ConfigurableSandbox::new());
    sandbox.grants.lock().unwrap().insert(
        (s.owner.address(), grantee),
        attestor_shared::sandbox::SandboxGrant {
            owner: format!("{:#x}", s.owner.address()),
            grantee: format!("{grantee:#x}"),
            actions: vec!["start".into(), "stop".into()],
            valid_until: 0,
            created_at: 1,
        },
    );
    s.state.sandbox = sandbox;
    s.state.sandbox_grantee = Some(format!("{grantee:#x}"));
    let env = signed_envelope_full(
        &priv_of(&s.holder),
        "start",
        "sb-1",
        serde_json::Value::Object(Default::default()),
        Utc::now().timestamp() + 120,
        "operators-start-nonce",
    );
    let headers = login_headers(
        &s,
        &SESSION_PRESET
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>(),
        &StorageAct::Read,
    );
    let (status, answer) = call(
        &s.state,
        Method::POST,
        "/start",
        Some(
            serde_json::to_string(&attestor_shared::LifecycleRequest {
                seal_id: s.seal_id,
                owner: env.wallet_address,
                sandbox_envelope: env,
                framework: None,
            })
            .unwrap(),
        ),
        headers,
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{answer}");
    assert_eq!(answer["error"]["code"], "storage_card_missing", "{answer}");
    assert!(s.jobs.submitted.lock().unwrap().is_empty());
    assert_eq!(
        storage.calls(),
        vec![StorageCall::ReadyToResume(s.seal_id, s.owner.address())],
        "storage is asked for the owner's card even when the operator pays"
    );
}

#[tokio::test]
async fn a_reset_by_an_operator_who_may_recreate_asks_for_the_owners_card() {
    // Li owns the agent; an operator Li appointed with recreate resets it.
    // The operator may pay for the sandbox — the card asked for is Li's.
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    let operator = PrivateKeySigner::random();
    s.repo
        .set_agent_id(s.seal_id, alloy::primitives::U256::from(7u64))
        .await
        .unwrap();
    {
        let mut rows = s.repo.by_seal.lock().unwrap();
        rows.get_mut(&s.seal_id).unwrap().framework = Some("0g-harness".into());
    }
    s.chain.set_owner_of(s.owner.address());
    super::operator::test_support::appoint_v1(
        &s.state,
        s.seal_id,
        &s.owner,
        0,
        operator.address(),
        true,
    )
    .await;
    static NONCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let message = serde_json::json!({
        "action": "create",
        "expires_at": Utc::now().timestamp() + 120,
        "nonce": format!("operator-reset-{}", NONCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst)),
        "payload": serde_json::json!({
            "snapshot": "0g-test-sealed",
            "sealed": true,
            "max_hourly_micros": 40_000
        }),
        "resource_id": "",
        "agentic_id": {
            "chain_id": 1,
            "contract": Address::ZERO,
            "seal_id": B256::from(SEAL),
            "operator_version": 1,
        },
        "provider": format!("{:#x}", Address::repeat_byte(0x33)),
    });
    let env = attestor_shared::mocks::signed_request(&priv_of(&operator), message);
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/reset",
        Some(
            serde_json::to_string(&attestor_shared::LifecycleRequest {
                seal_id: s.seal_id,
                owner: operator.address(),
                sandbox_envelope: env,
                framework: None,
            })
            .unwrap(),
        ),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, s.owner.address())],
        "the operator may pay; the card is the owner's"
    );
}

#[tokio::test]
async fn when_payer_and_storage_both_refuse_the_payer_is_the_answer() {
    let storage = MockAgentStorage::new();
    storage.refuse("ready", refused_create_refusal());
    let mut s = make_setup(storage.clone());
    s.chain.set_sandbox_balance(alloy::primitives::U256::ZERO);
    s.state.cfg.sandbox_serving_addr = Some(Address::repeat_byte(8));
    s.state.cfg.sandbox_provider_addr = Some(Address::repeat_byte(9));
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/reset",
        Some(lifecycle_body(s.seal_id, &s.owner, "create", "", None)),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{body}");
    assert_eq!(
        body["error"]["code"], "insufficient_sandbox_balance",
        "{body}"
    );
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, s.owner.address())],
        "both were asked, the payer's refusal answers"
    );
}

fn broker_envelope(
    priv_bytes: &[u8; 32],
    action: &str,
    provider: Option<Address>,
) -> attestor_shared::SandboxEnvelope {
    static NONCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let create = action == "create";
    let mut message = serde_json::json!({
        "action": action,
        "expires_at": Utc::now().timestamp() + 120,
        "nonce": format!("storage-{}", NONCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst)),
        "payload": if create {
            serde_json::json!({ "snapshot": "0g-test-sealed", "sealed": true, "max_hourly_micros": 40000 })
        } else {
            serde_json::json!({})
        },
        "resource_id": if create { "" } else { "sb-1" },
    });
    if let Some(provider) = provider {
        message["provider"] = serde_json::json!(format!("{provider:#x}"));
    }
    signed_request(priv_bytes, message)
}

fn paying_by_0g_account(s: &mut Setup) -> Arc<MockBroker> {
    let broker = MockBroker::new();
    let mut state = s.state.clone();
    state.cfg.sandbox_broker = Some(SandboxBroker {
        app_id: BROKER_APP.into(),
        url: "https://broker.test".into(),
        image_hashes: Default::default(),
    });
    state.ways = Arc::new(SandboxWays::new(
        state.sandbox.clone(),
        Some((
            BROKER_APP.into(),
            account_way(broker.clone(), MockProviders::new()),
        )),
        attestor_shared::broker::in_memory_placements(),
        InMemorySpentEnvelopes::new(),
    ));
    s.state = state;
    broker
}

#[tokio::test]
async fn payer_and_storage_are_asked_at_the_same_time() {
    let storage = MockAgentStorage::new();
    storage.slow_down("ready", Duration::from_millis(1_500));
    let mut s = make_setup(storage.clone());
    let broker = paying_by_0g_account(&mut s);
    broker.allow(
        s.owner.address(),
        &["create"],
        Utc::now().timestamp() + 3600,
    );
    broker
        .takes
        .lock()
        .unwrap()
        .insert("grant", Duration::from_millis(1_500));
    let env = broker_envelope(&priv_of(&s.owner), "create", Some(BROKER_SIGNER));
    let body = serde_json::to_string(&attestor_shared::LifecycleRequest {
        seal_id: s.seal_id,
        owner: env.wallet_address,
        sandbox_envelope: env,
        framework: None,
    })
    .unwrap();
    let started = Instant::now();
    let (status, answer) = call(
        &s.state,
        Method::POST,
        "/reset",
        Some(body),
        HeaderMap::new(),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(
        elapsed < Duration::from_millis(2_800),
        "one waits only for the slower of the two, not for both: {elapsed:?}"
    );
    assert_eq!(
        storage.calls(),
        vec![StorageCall::Ready(s.seal_id, s.owner.address())]
    );
    assert!(
        broker
            .calls()
            .iter()
            .any(|c| matches!(c, BrokerCall::Grant(_)) || matches!(c, BrokerCall::PayerAccount(_))),
        "{:?}",
        broker.calls()
    );
}

#[tokio::test]
async fn deploy_clone_and_stop_ask_nothing_of_storage() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    seed_boot(&s);

    let stop = lifecycle_body(s.seal_id, &s.owner, "stop", "sb-1", None);
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/stop",
        Some(stop),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    s.repo
        .set_agent_id(s.seal_id, alloy::primitives::U256::from(5u64))
        .await
        .unwrap();
    {
        let mut rows = s.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&s.seal_id).unwrap();
        d.agent_card = serde_json::json!({ "name": "the source" });
    }
    s.chain.set_owner_of(s.owner.address());
    s.chain.seed_idata(
        vec![attestor_shared::IntelligentData {
            description: "{}".into(),
            data_hash: B256::repeat_byte(0x33),
        }],
        vec![alloy::primitives::Bytes::from_static(b"sealed")],
    );
    let clone = clone_body(&s);
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/clone",
        Some(clone),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let deploy = deploy_body(&s);
    let (status, body) = call(
        &s.state,
        Method::POST,
        "/deploy",
        Some(deploy),
        HeaderMap::new(),
    )
    .await;
    assert!(status.is_success(), "{body}");

    assert!(storage.calls().is_empty(), "{:?}", storage.calls());
}

fn clone_body(s: &Setup) -> String {
    let canonical = serde_json::json!({
        "domain": <attestor_shared::auth::clone::CanonicalClone as attestor_shared::auth::Canonical>::DOMAIN,
        "idempotency_key": "clone-storage-1",
        "source_agent_id": 5,
        "target_owner": s.owner.address(),
    });
    let bytes = serde_json::to_vec(&canonical).unwrap();
    let sig: Vec<u8> = s
        .owner
        .sign_hash_sync(&B256::from(eip191_digest(&bytes)))
        .unwrap()
        .into();
    serde_json::json!({
        "idempotency_key": "clone-storage-1",
        "source_agent_id": 5,
        "target_owner": s.owner.address(),
        "owner_signature": format!("0x{}", hex::encode(&sig)),
        "owner_signed_message_b64": base64_encode(&bytes),
    })
    .to_string()
}

fn deploy_body(s: &Setup) -> String {
    let mut body = serde_json::json!({
        "idempotency_key": "deploy-storage-1",
        "owner": s.owner.address(),
        "name": "n",
        "description": "d",
        "i_data": [],
    });
    let mut signed = body.clone();
    signed["domain"] = serde_json::json!("AgenticID.Deploy.v1");
    let env = signed_request(&priv_of(&s.owner), signed);
    body["owner_signature"] = serde_json::json!(env.wallet_signature);
    body["owner_signed_message_b64"] = serde_json::json!(env.signed_message_b64);
    body.to_string()
}

// ── the operator's address for notices ───────────────────────────────────

const MAILBOX: &str = "billing@example.test";

fn notices_setup(storage: Arc<dyn AgentStorage>) -> (AppState, PrivateKeySigner, PrivateKeySigner) {
    let mut s = make_setup(storage);
    let admin = PrivateKeySigner::random();
    s.state.cfg.tapp_registry_addr = Address::repeat_byte(0x22);
    s.state.cfg.app_id = Some("attestor-test".into());
    s.state.cfg.chain_id = 1;
    s.state.cfg.agentic_id_addr = Address::ZERO;
    s.chain.set_tapp_owner(admin.address());
    (s.state, s.owner, admin)
}

fn notices_document(address: &str, code: Option<&str>) -> String {
    let mut doc = serde_json::json!({
        "schema": 1,
        "chain_id": 1,
        "agentic_id_addr": Address::ZERO,
        "tapp_registry_addr": Address::repeat_byte(0x22),
        "attestor_app_id": "attestor-test",
        "expires_at": Utc::now().timestamp() + 180,
        "address": address,
    });
    if let Some(code) = code {
        doc["code"] = serde_json::json!(code);
    }
    doc.to_string()
}

fn notices_signature(admin: &PrivateKeySigner, document: &str, domain: &str) -> String {
    use sha2::Digest;
    let message = format!(
        "{domain}:{}",
        hex::encode(sha2::Sha256::digest(document.as_bytes()))
    );
    let sig = admin.sign_message_sync(message.as_bytes()).unwrap();
    format!("0x{}", hex::encode(sig.as_bytes()))
}

async fn post_notices(
    state: &AppState,
    admin: &PrivateKeySigner,
    document: &str,
) -> (StatusCode, Value) {
    let signature = notices_signature(admin, document, "AgentDNA.StorageNotices.v1");
    post_notices_signed(state, document, &signature).await
}

async fn post_notices_signed(
    state: &AppState,
    document: &str,
    signature: &str,
) -> (StatusCode, Value) {
    call(
        state,
        Method::POST,
        "/storage/notices",
        Some(serde_json::json!({ "document": document, "signature": signature }).to_string()),
        HeaderMap::new(),
    )
    .await
}

#[tokio::test]
async fn the_operator_binds_the_notices_address_in_two_steps() {
    let storage = MockAgentStorage::new();
    let (state, _, admin) = notices_setup(storage.clone());
    let (status, body) = post_notices(&state, &admin, &notices_document(MAILBOX, None)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["ok"], true, "{body}");
    let (status, body) =
        post_notices(&state, &admin, &notices_document(MAILBOX, Some("123456"))).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(
        storage.calls(),
        vec![
            StorageCall::SendNoticesCode(MAILBOX.into()),
            StorageCall::BindNotices(MAILBOX.into(), "123456".into()),
        ]
    );
}

#[tokio::test]
async fn nobody_but_the_tapp_owner_mails_anybody() {
    let storage = MockAgentStorage::new();
    let (state, owner, admin) = notices_setup(storage.clone());
    let (status, body) = post_notices(&state, &owner, &notices_document(MAILBOX, None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        !serde_json::to_string(&body).unwrap().contains(MAILBOX),
        "the address is in no answer: {body}"
    );
    assert!(storage.calls().is_empty());

    let mut other_app = notices_document(MAILBOX, None);
    other_app = other_app.replace("attestor-test", "another-attestor");
    let (status, body) = post_notices(&state, &admin, &other_app).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(storage.calls().is_empty());
}

#[tokio::test]
async fn an_old_document_and_a_foreign_signature_are_refused() {
    let storage = MockAgentStorage::new();
    let (state, _, admin) = notices_setup(storage.clone());
    let mut old: serde_json::Value =
        serde_json::from_str(&notices_document(MAILBOX, None)).unwrap();
    old["expires_at"] = serde_json::json!(Utc::now().timestamp() - 10);
    let (status, body) = post_notices(&state, &admin, &old.to_string()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let document = notices_document(MAILBOX, None);
    let signature = notices_signature(&admin, &document, "AgentDNA.ProviderRegistry.v1");
    let (status, body) = post_notices_signed(&state, &document, &signature).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a provider-registry signature is no notices signature: {body}"
    );
    assert!(storage.calls().is_empty());
}

#[tokio::test]
async fn the_wrong_code_is_the_account_services_answer() {
    let storage = MockAgentStorage::new();
    storage.refuse(
        "bind_notices",
        StorageError::NoticesRefused("the code is not right".into()),
    );
    let (state, _, admin) = notices_setup(storage.clone());
    let (status, body) =
        post_notices(&state, &admin, &notices_document(MAILBOX, Some("000000"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "notices_refused", "{body}");
    assert_eq!(body["reason"], "the code is not right", "{body}");
    assert!(!serde_json::to_string(&body).unwrap().contains(MAILBOX));
}

#[tokio::test]
async fn an_address_or_a_code_that_is_not_formed_is_refused() {
    let storage = MockAgentStorage::new();
    let (state, _, admin) = notices_setup(storage.clone());
    let bad: Vec<&str> = vec![
        "billingexample.test",
        "billing example.test",
        "billing@example.test extra@example.test",
        "billing\x01@example.test",
    ];
    for address in bad {
        let document = notices_document(address, None);
        let (status, body) = post_notices(&state, &admin, &document).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address:?}: {body}");
        assert!(
            !serde_json::to_string(&body).unwrap().contains(address),
            "no malformed address is echoed: {body}"
        );
    }
    let long = format!("{}@example.test", "a".repeat(254));
    let (status, body) = post_notices(&state, &admin, &notices_document(&long, None)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    for code in ["123", "1234567890123", "12a456"] {
        let document = notices_document(MAILBOX, Some(code));
        let (status, body) = post_notices(&state, &admin, &document).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{code}: {body}");
    }
    assert!(storage.calls().is_empty());
}

#[tokio::test]
async fn a_document_the_route_does_not_take_is_refused_without_reading_it() {
    let storage = MockAgentStorage::new();
    let (state, _, admin) = notices_setup(storage.clone());
    let mut extra: serde_json::Value =
        serde_json::from_str(&notices_document(MAILBOX, None)).unwrap();
    extra["providers"] = serde_json::json!([]);
    let (status, body) = post_notices(&state, &admin, &extra.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let mut next: serde_json::Value =
        serde_json::from_str(&notices_document(MAILBOX, None)).unwrap();
    next["schema"] = serde_json::json!(2);
    let (status, body) = post_notices(&state, &admin, &next.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let padded = format!(
        "{}{}",
        notices_document(MAILBOX, None),
        " ".repeat(2 * 1024)
    );
    let (status, body) = post_notices(&state, &admin, &padded).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(storage.calls().is_empty());
}

#[tokio::test]
async fn without_storage_from_0g_accounts_the_operator_cannot_bind_an_address() {
    let (state, _, admin) = notices_setup(Arc::new(attestor_shared::agent_storage::NoStorage));
    let (status, body) = post_notices(&state, &admin, &notices_document(MAILBOX, None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "storage_off", "{body}");
}

fn with_a_file(hash: B256) -> StorageAccess {
    StorageAccess {
        version: 1,
        relayer: "https://storage.test".into(),
        chain_id: 1,
        payouts: "0x".into(),
        write: None,
        read: vec![],
        files: vec![FileToRead {
            account: "one".into(),
            hash,
            size: 12,
        }],
    }
}

async fn asked_after_a_moment(storage: &MockAgentStorage, from: usize) -> Vec<StorageCall> {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    storage.calls().split_off(from)
}

#[tokio::test]
async fn the_files_are_read_while_the_sandbox_is_made() {
    let hash = B256::repeat_byte(3);
    for (route, action) in [
        ("/reset", "create"),
        ("/start", "create"),
        ("/start", "start"),
    ] {
        for known in [true, false] {
            let storage = MockAgentStorage::new();
            if known {
                *storage.boot.lock().unwrap() = Some(with_a_file(hash));
            } else {
                storage.refuse("for_boot", StorageError::Busy);
            }
            let s = make_setup(storage.clone());
            seed_boot(&s);
            let resource = if action == "create" { "" } else { "sb-1" };
            let request = lifecycle_body(s.seal_id, &s.owner, action, resource, None);
            let (status, body) =
                call(&s.state, Method::POST, route, Some(request), HeaderMap::new()).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{route} {action}: {body}");
            let owner = s.owner.address();
            let mut wanted = Vec::new();
            if action == "create" {
                wanted.push(StorageCall::ForBoot(s.seal_id, owner));
                if known {
                    wanted.push(StorageCall::ReadAhead(s.seal_id, vec![hash]));
                }
            }
            assert_eq!(
                asked_after_a_moment(&storage, 1).await,
                wanted,
                "{route} {action}, known: {known}"
            );
        }
    }
}

const BOOT: &str = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0";

fn asks_for_files(seal: SealId, signer: &PrivateKeySigner, boot: &str) -> String {
    let text = attestor_shared::auth::files::canonical_message(seal, boot);
    let digest = alloy::primitives::keccak256(text.as_bytes());
    let signature: Vec<u8> = signer.sign_hash_sync(&digest).unwrap().into();
    serde_json::json!({
        "seal_id": seal,
        "status_binding": boot,
        "agent_seal_signature": format!("0x{}", hex::encode(signature)),
    })
    .to_string()
}

#[tokio::test]
async fn the_running_boot_gets_the_files_and_nobody_else() {
    let storage = MockAgentStorage::new();
    let s = make_setup(storage.clone());
    let (agent, stranger) = (PrivateKeySigner::random(), PrivateKeySigner::random());
    let seal = s.seal_id;
    s.repo.by_seal.lock().unwrap().get_mut(&seal).unwrap().agent_seal_addr = agent.address();
    s.repo
        .status_bindings
        .lock()
        .unwrap()
        .insert(seal, binding_hash(BOOT));
    let ahead = |n: u8, content: &'static [u8]| FileAhead {
        account: format!("account-{n}"),
        hash: B256::repeat_byte(n),
        file: StoredFile {
            bytes: content.into(),
            chunk_size: 1 << 20,
        },
    };
    let files = vec![ahead(1, b"sealed\nbytes"), ahead(2, b"")];
    storage.ahead.lock().unwrap().insert(seal, files);
    let other_boot = "a0".repeat(32);
    let unknown = B256::repeat_byte(9);
    for (request, status) in [
        (asks_for_files(seal, &stranger, BOOT), StatusCode::UNAUTHORIZED),
        (asks_for_files(seal, &agent, &other_boot), StatusCode::FORBIDDEN),
        (asks_for_files(seal, &agent, "a boot"), StatusCode::BAD_REQUEST),
        (asks_for_files(unknown, &agent, BOOT), StatusCode::NOT_FOUND),
    ] {
        let (said, body) =
            call(&s.state, Method::POST, "/agent/files", Some(request), HeaderMap::new()).await;
        assert_eq!(said, status, "{body}");
    }
    assert!(storage.calls().is_empty());

    let request = Request::post("/agent/files")
        .header("content-type", "application/json")
        .body(Body::from(asks_for_files(seal, &agent, BOOT)))
        .unwrap();
    let response = router(s.state.clone()).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/octet-stream");
    assert_eq!(response.headers()["x-accel-buffering"], "no");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let head = |n: &str, size: usize| {
        format!(
            r#"{{"account":"account-{}","chunk_size":1048576,"hash":"0x{}","size":{size}}}"#,
            n.trim_start_matches('0'),
            n.repeat(32)
        )
    };
    assert_eq!(
        String::from_utf8(body.to_vec()).unwrap(),
        format!("{}\nsealed\nbytes{}\n", head("01", 12), head("02", 0))
    );

    let again = asks_for_files(seal, &agent, BOOT);
    let (status, _) =
        call(&s.state, Method::POST, "/agent/files", Some(again), HeaderMap::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing was read ahead");
}
