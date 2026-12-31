//! The routes on both ways to pay for a sandbox, called over the router: who
//! may sign, whom the signature has to name, and what is asked before a job is
//! taken on.

use super::operator::test_support::appoint_v1;
use super::router;
use crate::state::{state_for_tests, AppState};
use alloy::primitives::{keccak256, Address, B256, U256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use attestor_shared::auth::delegation::{DelegationWire, SESSION_PRESET};
use attestor_shared::auth::status::{self, BootAuthorization};
use attestor_shared::broker::{
    InMemoryPlacementRepo, Offer, PayerAccount, Placement, PlacementRepo,
};
use attestor_shared::broker_mocks::{
    account_way, BrokerCall, MockBroker, MockOrder, MockProviders, BROKER_APP, BROKER_SIGNER,
    PROVIDER_APP,
};
use attestor_shared::config::SandboxBroker;
use attestor_shared::mocks::{
    deployment_fixture, signed_request, ConfigurableSandbox, InMemoryDeploymentRepo,
    InMemoryJobQueue, MockChain,
};
use attestor_shared::sandbox::{eip191_digest, SandboxGrant};
use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays, SpentEnvelopes};
use attestor_shared::{
    ContainerReportStatus, DeploymentPhase, SandboxEnvelope, SealId, StageStatus, StatusReport,
};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use tower::util::ServiceExt;

const OWNER: [u8; 32] = [0x11; 32];
const OPERATOR: [u8; 32] = [0x13; 32];
const STRANGER: [u8; 32] = [0x14; 32];
const HOLDER: [u8; 32] = [0x15; 32];
const SOMEBODY: Address = Address::repeat_byte(0x77);
const DEPOSIT: Address = Address::repeat_byte(0x33);
const THIRD: Address = Address::repeat_byte(0x44);
const APP: Address = Address::repeat_byte(0xa7);
const SEAL: SealId = B256::repeat_byte(0xab);
const SANDBOX: &str = "sb-1";

fn key(private: &[u8; 32]) -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&B256::from(*private)).unwrap()
}

fn wallet(private: &[u8; 32]) -> Address {
    key(private).address()
}

/// Counts what a listing costs.
#[derive(Default)]
struct CountedPlacements {
    rows: InMemoryPlacementRepo,
    single: AtomicUsize,
    lists: AtomicUsize,
}

#[async_trait::async_trait]
impl PlacementRepo for CountedPlacements {
    async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
        self.rows.record(placement).await
    }
    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
        self.single.fetch_add(1, Ordering::SeqCst);
        self.rows.get(sandbox_id).await
    }
    async fn get_many(&self, ids: &[String]) -> anyhow::Result<HashMap<String, Placement>> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.rows.get_many(ids).await
    }
}

/// One minted, running agent of `OWNER`, a deposit provider and a broker.
struct World {
    state: AppState,
    broker: Arc<MockBroker>,
    providers: Arc<MockProviders>,
    deposit: Arc<ConfigurableSandbox>,
    chain: Arc<MockChain>,
    repo: Arc<InMemoryDeploymentRepo>,
    jobs: Arc<InMemoryJobQueue>,
    placements: Arc<CountedPlacements>,
    spent: Arc<InMemorySpentEnvelopes>,
}

fn world() -> World {
    let world = world_without_a_broker();
    let providers = MockProviders::new();
    let way = account_way(world.broker.clone(), providers.clone());
    let mut state = world.state;
    state.cfg.sandbox_broker = Some(SandboxBroker {
        app_id: BROKER_APP.into(),
        url: "https://broker.test".into(),
        image_hashes: BTreeMap::new(),
    });
    let ways = SandboxWays::new(
        world.deposit.clone(),
        Some((BROKER_APP.into(), way)),
        world.placements.clone(),
        world.spent.clone(),
    );
    state.ways = Arc::new(ways.with_deposit_provider(DEPOSIT));
    state.sandbox = state.ways.clone();
    World {
        state,
        providers,
        ..world
    }
}

fn world_without_a_broker() -> World {
    let deposit = Arc::new(ConfigurableSandbox::new());
    *deposit.service.lock().unwrap() = Some((DEPOSIT, "https://deposit.test".into()));
    let chain = Arc::new(MockChain::new());
    chain.set_owner_of(wallet(&OWNER));
    let repo = Arc::new(InMemoryDeploymentRepo::new());
    let jobs = Arc::new(InMemoryJobQueue::new());
    let placements = Arc::new(CountedPlacements::default());
    let spent = InMemorySpentEnvelopes::new();
    let mut state = state_for_tests();
    state.sandbox = deposit.clone();
    state.sandbox_grantee = Some(format!("{APP:#x}"));
    state.chain = chain.clone();
    state.deployments = repo.clone();
    state.jobs = jobs.clone();
    state.ways = Arc::new(SandboxWays::new(
        deposit.clone(),
        None,
        placements.clone(),
        spent.clone(),
    ));
    let broker = MockBroker::new();
    let world = World {
        state,
        providers: MockProviders::new(),
        broker: broker.clone(),
        deposit,
        chain,
        repo,
        jobs,
        placements,
        spent,
    };
    world.run_agent(None);
    world
}

impl World {
    /// The agent in the sandbox `SANDBOX`, created for `operator` or its owner.
    fn run_agent(&self, operator: Option<Address>) {
        let now = Utc::now();
        let mut agent = deployment_fixture(SEAL);
        agent.owner = wallet(&OWNER);
        agent.agent_id = Some(U256::from(1));
        agent.framework = Some("0g-harness".into());
        agent.sandbox_id = Some(SANDBOX.into());
        agent.provisioned_at = Some(now);
        agent.phase = DeploymentPhase::Running;
        agent.storage_stage = StageStatus::Confirmed { at: now };
        agent.mint_stage = StageStatus::Confirmed { at: now };
        agent.container_stage = StageStatus::Confirmed { at: now };
        self.repo.seed(agent);
        self.repo.boot_authorizations.lock().unwrap().insert(
            SEAL,
            BootAuthorization {
                generation: 1,
                ticket_hash: [9; 32],
                ticket_issued_at: Some(now.timestamp()),
                enabled: true,
                started_at: 1,
                owner: Some(wallet(&OWNER)),
                sandbox_id: Some(SANDBOX.into()),
                container_pubkey: None,
                operator,
                operator_version: operator.map(|_| 1),
            },
        );
    }

    async fn appoint(&self) {
        appoint_v1(&self.state, SEAL, &key(&OWNER), 0, wallet(&OPERATOR), true).await;
        self.run_agent(Some(wallet(&OPERATOR)));
    }

    /// The broker sold the agent's sandbox to `payer`.
    async fn bought_by(&self, payer: Address) {
        self.placements
            .record(&placement(SANDBOX, payer))
            .await
            .unwrap();
    }

    fn allow(&self, payer: Address) {
        self.broker.allow(
            payer,
            &["create", "start", "stop", "delete"],
            Utc::now().timestamp() + 600,
        );
    }

    fn jobs(&self) -> usize {
        self.jobs.submitted.lock().unwrap().len()
    }

    async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        self.call("POST", uri, HeaderMap::new(), Some(body)).await
    }

    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        self.call("GET", uri, HeaderMap::new(), None).await
    }

    async fn call_with_headers(
        &self,
        uri: &str,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut request = Request::builder().method("GET").uri(uri);
        request.headers_mut().unwrap().extend(HeaderMap::new());
        let request = request.body(Body::empty()).unwrap();
        let response = router(self.state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, headers, value)
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        headers: HeaderMap,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(uri);
        request.headers_mut().unwrap().extend(headers);
        let request = request
            .header("Content-Type", "application/json")
            .body(body.map_or(Body::empty(), |body| Body::from(body.to_string())))
            .unwrap();
        let response = router(self.state.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }
}

fn placement(sandbox_id: &str, payer: Address) -> Placement {
    Placement {
        sandbox_id: sandbox_id.into(),
        broker_app_id: BROKER_APP.into(),
        seal_id: SEAL,
        payer,
        provider_app_id: PROVIDER_APP.into(),
        preview_urls: BTreeMap::from([(8080, format!("https://8080-{sandbox_id}.provider.test"))]),
        hourly_micros: None,
        stopped_hourly_micros: None,
    }
}

/// A fresh signed request of the wallet `private`.
fn envelope(private: &[u8; 32], action: &str, provider: Option<Address>) -> SandboxEnvelope {
    let mut message = request(action, provider);
    if *private == OPERATOR {
        message["agentic_id"] = json!({
            "chain_id": 1,
            "contract": Address::ZERO,
            "seal_id": SEAL,
            "operator_version": 1,
        });
    }
    signed_request(private, message)
}

fn request(action: &str, provider: Option<Address>) -> Value {
    static NONCE: AtomicUsize = AtomicUsize::new(0);
    let create = action == "create";
    let mut message = json!({
        "action": action,
        "expires_at": Utc::now().timestamp() + 120,
        "nonce": format!("ways-{}", NONCE.fetch_add(1, Ordering::SeqCst)),
        "payload": if create {
            json!({ "snapshot": "0g-test-sealed", "sealed": true, "max_hourly_micros": 40000 })
        } else {
            json!({})
        },
        "resource_id": if create { "" } else { SANDBOX },
    });
    if let Some(provider) = provider {
        message["provider"] = json!(format!("{provider:#x}"));
    }
    message
}

fn lifecycle(envelope: &SandboxEnvelope) -> Value {
    json!({ "seal_id": SEAL, "owner": wallet(&OWNER), "sandbox_envelope": envelope })
}

fn deploy(private: &[u8; 32], idempotency_key: &str, envelope: Option<&SandboxEnvelope>) -> Value {
    let mut body = json!({
        "idempotency_key": idempotency_key,
        "owner": wallet(private),
        "name": "n",
        "description": "d",
        "i_data": [],
    });
    let mut signed = body.clone();
    signed["domain"] = json!("AgenticID.Deploy.v1");
    let signed = signed_request(private, signed);
    body["owner_signature"] = json!(signed.wallet_signature);
    body["owner_signed_message_b64"] = json!(signed.signed_message_b64);
    if let Some(envelope) = envelope {
        body["sandbox_envelope"] = json!(envelope);
    }
    body
}

fn asked_before_an_order(payer: Address) -> Vec<BrokerCall> {
    vec![BrokerCall::Grant(payer), BrokerCall::PayerAccount(payer)]
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    Deploy,
    Start,
    FirstStart,
    Stop,
    Reset,
    Retry,
}

impl Route {
    const ALL: [Route; 6] = [
        Route::Deploy,
        Route::Start,
        Route::FirstStart,
        Route::Stop,
        Route::Reset,
        Route::Retry,
    ];

    fn action(self) -> &'static str {
        match self {
            Route::Start => "start",
            Route::Stop => "stop",
            _ => "create",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Route::Deploy => "/deploy",
            Route::Start | Route::FirstStart => "/start",
            Route::Stop => "/stop",
            Route::Reset => "/reset",
            Route::Retry => "/retry",
        }
    }

    fn body(self, signer: &[u8; 32], envelope: &SandboxEnvelope) -> Value {
        match self {
            Route::Deploy => deploy(signer, "key-1", Some(envelope)),
            _ => lifecycle(envelope),
        }
    }

    fn done(self) -> StatusCode {
        match self {
            Route::Deploy => StatusCode::OK,
            _ => StatusCode::ACCEPTED,
        }
    }
}

const SELLERS: [(&str, Option<Address>); 4] = [
    ("the broker", Some(BROKER_SIGNER)),
    ("the deposit provider", Some(DEPOSIT)),
    ("a third party", Some(THIRD)),
    ("nobody", None),
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Signer {
    /// The owner, who also pays for the sandbox there is.
    PayingOwner,
    /// The owner, whose agent runs in somebody else's sandbox.
    Owner,
    PayingOperator,
    Operator,
    Stranger,
}

impl Signer {
    const ALL: [Signer; 5] = [
        Signer::PayingOwner,
        Signer::Owner,
        Signer::PayingOperator,
        Signer::Operator,
        Signer::Stranger,
    ];

    fn key(self) -> &'static [u8; 32] {
        match self {
            Signer::PayingOwner | Signer::Owner => &OWNER,
            Signer::PayingOperator | Signer::Operator => &OPERATOR,
            Signer::Stranger => &STRANGER,
        }
    }

    fn pays(self) -> bool {
        matches!(self, Signer::PayingOwner | Signer::PayingOperator)
    }
}

fn expected(
    route: Route,
    seller: Option<Address>,
    signer: Signer,
    bought_at_the_broker: bool,
) -> (StatusCode, Option<&'static str>) {
    // Whoever signs a deploy owns what comes of it.
    let may = match signer {
        Signer::PayingOwner | Signer::Owner => true,
        Signer::PayingOperator | Signer::Operator => route != Route::Retry && seller.is_some(),
        Signer::Stranger => false,
    };
    if !may && route != Route::Deploy {
        return (StatusCode::UNAUTHORIZED, None);
    }
    if !matches!(route, Route::Start | Route::Stop) {
        return (route.done(), None);
    }
    if (seller == Some(BROKER_SIGNER)) != bought_at_the_broker {
        return (StatusCode::CONFLICT, Some("wrong_seller"));
    }
    if bought_at_the_broker && route == Route::Start && !signer.pays() {
        return (StatusCode::CONFLICT, Some("not_the_payer"));
    }
    (StatusCode::ACCEPTED, None)
}

#[tokio::test]
async fn every_route_takes_exactly_the_signatures_that_fit() {
    for bought_at_the_broker in [true, false] {
        for route in Route::ALL {
            for (named, seller) in SELLERS {
                for signer in Signer::ALL {
                    let case = format!(
                        "{route:?} signed by {signer:?} for {named}, sandbox bought at the broker: {bought_at_the_broker}"
                    );
                    let w = world();
                    if signer.key() == &OPERATOR {
                        w.appoint().await;
                    }
                    let me = wallet(signer.key());
                    w.allow(me);
                    if bought_at_the_broker {
                        w.bought_by(if signer.pays() { me } else { SOMEBODY }).await;
                    }
                    let envelope = envelope(signer.key(), route.action(), seller);
                    let body = route.body(signer.key(), &envelope);
                    let (status, answer) = w.post(route.path(), body).await;

                    let (want, code) = expected(route, seller, signer, bought_at_the_broker);
                    assert_eq!(status, want, "{case}: {answer}");
                    if let Some(code) = code {
                        assert_eq!(answer["error"]["code"], code, "{case}: {answer}");
                    }
                    let taken = want == route.done();
                    assert_eq!(w.jobs(), usize::from(taken), "{case}");
                    let asked = match (taken && seller == Some(BROKER_SIGNER), route) {
                        // The agent runs: a retry buys nothing.
                        (false, _) | (_, Route::Stop | Route::Retry) => vec![],
                        (true, Route::Start) => vec![BrokerCall::Grant(me)],
                        (true, _) => asked_before_an_order(me),
                    };
                    assert_eq!(w.broker.calls(), asked, "{case}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_broker_that_is_down_stops_only_what_goes_to_it() {
    for route in Route::ALL {
        for (named, seller) in SELLERS {
            for bought_at_the_broker in [true, false] {
                let case = format!("{route:?} for {named}, bought there: {bought_at_the_broker}");
                let w = world();
                if bought_at_the_broker {
                    w.bought_by(wallet(&OWNER)).await;
                }
                w.broker.down.store(true, Ordering::SeqCst);
                let envelope = envelope(&OWNER, route.action(), seller);
                let (status, answer) = w.post(route.path(), route.body(&OWNER, &envelope)).await;

                let stopped = match route {
                    Route::Start | Route::Stop => bought_at_the_broker,
                    _ => !matches!(seller, None | Some(DEPOSIT)),
                };
                if stopped {
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{case}: {answer}");
                    assert_eq!(
                        answer["error"]["code"], "sandbox_broker_unavailable",
                        "{case}"
                    );
                } else {
                    assert_eq!(status, route.done(), "{case}: {answer}");
                }
                assert_eq!(w.jobs(), usize::from(!stopped), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn while_nobody_can_verify_the_broker_an_owner_still_stops_an_agent() {
    for route in Route::ALL {
        let w = world();
        w.allow(wallet(&OWNER));
        w.bought_by(wallet(&OWNER)).await;
        w.broker.unverified.store(true, Ordering::SeqCst);
        let (_, config) = w.get("/config").await;
        let named = config["sandbox_broker"]["signer"].as_str().unwrap();
        assert_eq!(named, format!("{BROKER_SIGNER:#x}"));

        let envelope = envelope(&OWNER, route.action(), Some(BROKER_SIGNER));
        let (status, answer) = w.post(route.path(), route.body(&OWNER, &envelope)).await;
        if let Route::Stop = route {
            assert_eq!(status, route.done(), "{answer}");
            assert_eq!(w.jobs(), 1);
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{route:?}: {answer}");
            assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");
            assert_eq!(w.jobs(), 0, "{route:?}");
        }
    }
}

#[tokio::test]
async fn without_a_broker_every_request_goes_on_as_before() {
    for route in Route::ALL {
        for (named, seller) in SELLERS {
            let w = world_without_a_broker();
            let envelope = envelope(&OWNER, route.action(), seller);
            let (status, answer) = w.post(route.path(), route.body(&OWNER, &envelope)).await;
            assert_eq!(status, route.done(), "{route:?} for {named}: {answer}");
            assert_eq!(w.jobs(), 1, "{route:?} for {named}");
        }
    }
}

#[tokio::test]
async fn a_sandbox_of_a_broker_no_longer_in_use_is_nobodys_to_start() {
    let w = world_without_a_broker();
    w.bought_by(wallet(&OWNER)).await;
    for route in [Route::Start, Route::Stop] {
        let envelope = envelope(&OWNER, route.action(), Some(DEPOSIT));
        let (status, answer) = w.post(route.path(), lifecycle(&envelope)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
        assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");
    }
    assert_eq!(w.jobs(), 0);
}

#[tokio::test]
async fn a_signed_request_outside_the_rules_is_refused_before_a_job() {
    let edits: [(&str, fn(&mut Value, i64), &str); 5] = [
        (
            "expired",
            |m, now| m["expires_at"] = json!(now - 1),
            "expired",
        ),
        (
            "too long",
            |m, now| m["expires_at"] = json!(now + 310),
            "5 minutes at most",
        ),
        (
            "typed",
            |m, _| m["type"] = json!("register"),
            "not a request",
        ),
        (
            "no nonce",
            |m, _| m["nonce"] = json!(""),
            "nonce of 1 to 128",
        ),
        (
            "long nonce",
            |m, _| m["nonce"] = json!("n".repeat(129)),
            "nonce of 1 to 128",
        ),
    ];
    for route in Route::ALL {
        for (expires_in, nonce) in [(300, 1), (5, 128)] {
            let w = world();
            w.allow(wallet(&OWNER));
            w.bought_by(wallet(&OWNER)).await;
            let mut message = request(route.action(), Some(BROKER_SIGNER));
            message["expires_at"] = json!(Utc::now().timestamp() + expires_in);
            message["nonce"] = json!("n".repeat(nonce));
            let envelope = signed_request(&OWNER, message);
            let (status, answer) = w.post(route.path(), route.body(&OWNER, &envelope)).await;
            assert_eq!(status, route.done(), "{route:?}, at the limit: {answer}");
        }
        for (name, edit, says) in edits {
            let w = world();
            w.allow(wallet(&OWNER));
            w.bought_by(wallet(&OWNER)).await;
            let mut message = request(route.action(), Some(BROKER_SIGNER));
            edit(&mut message, Utc::now().timestamp());
            let envelope = signed_request(&OWNER, message);
            let (status, answer) = w.post(route.path(), route.body(&OWNER, &envelope)).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{route:?} {name}: {answer}"
            );
            let message = answer["error"]["message"].as_str().unwrap();
            assert!(message.contains(says), "{route:?} {name}: {message}");
            assert_eq!(w.jobs(), 0, "{route:?} {name}");
        }
    }
}

#[tokio::test]
async fn a_used_signature_buys_nothing_more_but_a_repeated_deploy_gets_its_first_answer() {
    for route in Route::ALL {
        let w = world();
        w.allow(wallet(&OWNER));
        w.bought_by(wallet(&OWNER)).await;
        let envelope = envelope(&OWNER, route.action(), Some(BROKER_SIGNER));
        let body = route.body(&OWNER, &envelope);
        let (status, first) = w.post(route.path(), body.clone()).await;
        assert_eq!(status, route.done(), "{route:?}: {first}");
        let signed: Value =
            serde_json::from_slice(&B64.decode(&envelope.signed_message_b64).unwrap()).unwrap();
        w.spent
            .spend(
                envelope.wallet_address,
                signed["nonce"].as_str().unwrap(),
                signed["expires_at"].as_i64().unwrap(),
            )
            .await
            .unwrap();

        let (status, again) = w.post(route.path(), body).await;
        if route == Route::Deploy {
            assert_eq!(status, StatusCode::OK, "{again}");
            assert_eq!(again["seal_id"], first["seal_id"]);
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route:?}: {again}");
        }
        assert_eq!(w.jobs(), 1, "{route:?}");
    }
}

#[tokio::test]
async fn a_used_stop_is_refused_at_once_on_the_deposit_way_too() {
    let w = world();
    let envelope = envelope(&OWNER, "stop", Some(DEPOSIT));
    let (status, first) = w.post("/stop", lifecycle(&envelope)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    let signed: Value =
        serde_json::from_slice(&B64.decode(&envelope.signed_message_b64).unwrap()).unwrap();
    let (nonce, until) = (signed["nonce"].as_str(), signed["expires_at"].as_i64());
    w.spent
        .spend(envelope.wallet_address, nonce.unwrap(), until.unwrap())
        .await
        .unwrap();
    let (status, again) = w.post("/stop", lifecycle(&envelope)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{again}");
    let message = again["error"]["message"].as_str().unwrap();
    assert!(message.contains("used already"), "{message}");
    assert_eq!(w.jobs(), 1);
}

#[tokio::test]
async fn a_repeated_deploy_gets_its_first_answer_whatever_has_changed_since() {
    let me = wallet(&OWNER);
    let changes: [(&str, fn(&mut World, Address)); 4] = [
        ("the account is empty", |w, me| {
            let account = PayerAccount {
                serve: false,
                reason: "no_funds".into(),
                left_micros: Some(0),
            };
            w.broker.accounts.lock().unwrap().insert(me, account);
        }),
        ("the grant is gone", |w, _| {
            w.broker.grants.lock().unwrap().clear();
        }),
        ("the broker is down", |w, _| {
            w.broker.down.store(true, Ordering::SeqCst);
        }),
        ("the deposit is empty", |w, _| {
            w.state.cfg.sandbox_serving_addr = Some(Address::repeat_byte(8));
            w.chain.set_sandbox_balance(U256::ZERO);
        }),
    ];
    for seller in [BROKER_SIGNER, DEPOSIT] {
        for (name, change) in changes {
            let mut w = world();
            w.allow(me);
            let envelope = envelope(&OWNER, "create", Some(seller));
            let body = deploy(&OWNER, "key-1", Some(&envelope));
            let (status, first) = w.post("/deploy", body.clone()).await;
            assert_eq!(status, StatusCode::OK, "{first}");
            change(&mut w, me);
            let asked = w.broker.calls().len();
            let (status, again) = w.post("/deploy", body).await;
            assert_eq!(status, StatusCode::OK, "{name}: {again}");
            assert_eq!(again, first, "{name}");
            assert_eq!(w.jobs(), 1, "{name}");
            assert_eq!(w.broker.calls().len(), asked, "{name}: nobody is asked");
        }
    }
}

#[tokio::test]
async fn a_used_signature_makes_no_second_agent_under_another_key() {
    let w = world();
    w.allow(wallet(&OWNER));
    let envelope = envelope(&OWNER, "create", Some(BROKER_SIGNER));
    let (status, _) = w
        .post("/deploy", deploy(&OWNER, "key-1", Some(&envelope)))
        .await;
    assert_eq!(status, StatusCode::OK);
    let signed: Value =
        serde_json::from_slice(&B64.decode(&envelope.signed_message_b64).unwrap()).unwrap();
    let (nonce, until) = (signed["nonce"].as_str(), signed["expires_at"].as_i64());
    w.spent
        .spend(envelope.wallet_address, nonce.unwrap(), until.unwrap())
        .await
        .unwrap();
    let agents = w.repo.by_seal.lock().unwrap().len();
    let (status, answer) = w
        .post("/deploy", deploy(&OWNER, "key-2", Some(&envelope)))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    let message = answer["error"]["message"].as_str().unwrap();
    assert!(message.contains("used already"), "{message}");
    assert_eq!(w.jobs(), 1);
    assert_eq!(w.repo.by_seal.lock().unwrap().len(), agents);
}

// ── Before an order ───────────────────────────────────────────────────

fn creates() -> impl Iterator<Item = Route> {
    Route::ALL
        .into_iter()
        .filter(|route| route.action() == "create")
}

/// The agent's sandbox is gone: a retry buys a new one.
fn lost_its_sandbox(w: &World) {
    w.repo
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&SEAL)
        .unwrap()
        .container_stage = StageStatus::Failed {
        at: Utc::now(),
        reason: "the sandbox is gone".into(),
    };
}

async fn create_for_the_broker(w: &World, route: Route) -> (StatusCode, Value) {
    if route == Route::Retry {
        lost_its_sandbox(w);
    }
    let envelope = envelope(&OWNER, "create", Some(BROKER_SIGNER));
    w.post(route.path(), route.body(&OWNER, &envelope)).await
}

#[tokio::test]
async fn an_account_that_has_not_allowed_agentdna_is_asked_to() {
    let me = wallet(&OWNER);
    let hour = Utc::now().timestamp() + 3600;
    for route in creates() {
        for (name, actions, until) in [
            ("no grant", None, hour),
            ("one without create", Some(["start", "stop"]), hour),
            (
                "one that ended",
                Some(["create", "start"]),
                Utc::now().timestamp() - 1,
            ),
        ] {
            let w = world();
            if let Some(actions) = actions {
                w.broker.allow(me, &actions, until);
            }
            let (status, answer) = create_for_the_broker(&w, route).await;
            assert_eq!(
                status,
                StatusCode::PAYMENT_REQUIRED,
                "{route:?} {name}: {answer}"
            );
            assert_eq!(answer["error"]["code"], "sandbox_grant_missing", "{name}");
            assert_eq!(answer["way"], "account", "{name}");
            assert_eq!(answer["action"], "create", "{name}");
            assert_eq!(w.jobs(), 0, "{route:?} {name}");
        }
    }
}

#[tokio::test]
async fn an_account_that_does_not_serve_says_why() {
    let me = wallet(&OWNER);
    let serves = PayerAccount {
        serve: true,
        reason: String::new(),
        left_micros: Some(5),
    };
    let refuses = |reason: &str| PayerAccount {
        serve: false,
        reason: reason.into(),
        left_micros: Some(0),
    };
    for route in creates() {
        for (account, reason, words) in [
            (refuses("no_funds"), "no_funds", "the 0G account has no money left"),
            (
                refuses("key_budget"),
                "key_budget",
                "the limit set for this wallet",
            ),
        ] {
            let w = world();
            w.allow(me);
            w.broker.accounts.lock().unwrap().insert(me, account);
            let (status, answer) = create_for_the_broker(&w, route).await;
            assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{route:?}: {answer}");
            assert_eq!(answer["error"]["code"], "account_refused");
            assert_eq!(answer["reason"], reason);
            let message = answer["error"]["message"].as_str().unwrap();
            assert!(message.contains(words), "{message}");
            assert!(!message.contains("deposit"), "{message}");
            assert_eq!(w.jobs(), 0);
        }
        let w = world();
        w.allow(me);
        w.broker.accounts.lock().unwrap().insert(me, serves.clone());
        let (status, answer) = create_for_the_broker(&w, route).await;
        assert_eq!(status, route.done(), "{answer}");
    }
}

#[tokio::test]
async fn a_wallet_that_is_no_usable_key_is_told_so() {
    for (code, want, reason) in [
        ("unknown_key", "account_refused", Some("unknown_key")),
        ("key_not_usable", "account_refused", Some("key_not_usable")),
        ("key_unusable", "account_refused", Some("key_unusable")),
        ("no_grant", "sandbox_grant_missing", None),
    ] {
        let w = world();
        if reason.is_some() {
            w.allow(wallet(&OWNER));
        } else {
            w.broker.refuse("grant", 502, "registry_unavailable", "");
        }
        w.broker.refuse("payer_account", 403, code, "");
        let (status, answer) = create_for_the_broker(&w, Route::Reset).await;
        assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{code}: {answer}");
        assert_eq!(answer["error"]["code"], want, "{code}");
        match reason {
            Some(reason) => assert_eq!(answer["reason"], reason, "{answer}"),
            None => assert_eq!(answer["way"], "account", "{answer}"),
        }
        assert_eq!(w.jobs(), 0, "{code}");
    }
}

#[tokio::test]
async fn what_is_missing_is_said_in_the_order_it_is_mended() {
    let w = world();
    w.broker.refuse("payer_account", 403, "unknown_key", "");
    let (status, answer) = create_for_the_broker(&w, Route::Reset).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(answer["error"]["code"], "sandbox_grant_missing", "{answer}");
}

#[tokio::test]
async fn a_broker_that_takes_nothing_from_agentdna_is_not_the_payers_to_mend() {
    let me = wallet(&OWNER);
    let refusals = [
        ("payer_account", "no_grant"),
        ("payer_account", "grantee_not_allowed"),
        ("grant", "grantee_not_allowed"),
    ];
    let check = |case: String, (status, answer): (StatusCode, Value)| {
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{case}: {answer}"
        );
        assert_eq!(
            answer["error"]["code"], "sandbox_broker_unavailable",
            "{case}"
        );
        let message = answer["error"]["message"].as_str().unwrap();
        assert!(message.contains("takes no requests"), "{case}: {message}");
        assert!(!message.contains("allow it"), "{case}: {message}");
    };
    for (op, code) in refusals {
        for route in creates() {
            let w = world();
            w.allow(me);
            w.broker.refuse(op, 403, code, "");
            let case = format!("{route:?}, {op} {code}");
            check(case, create_for_the_broker(&w, route).await);
            assert_eq!(w.jobs(), 0);
        }
    }
    for signer in [&OWNER, &HOLDER] {
        let w = world();
        w.bought_by(me).await;
        w.broker.refuse("grant", 403, "grantee_not_allowed", "");
        check("a start".into(), start_as(&w, signer).await);
        assert_eq!(w.jobs(), 0);
    }
    let w = world();
    w.broker.refuse("grant", 403, "grantee_not_allowed", "");
    let uri = format!("/sandbox-grant?owner={me:#x}&way=account");
    check("the lookup".into(), w.get(&uri).await);
}

#[tokio::test]
async fn a_retry_asks_for_money_only_when_it_buys_a_sandbox() {
    let me = wallet(&OWNER);
    let body = || lifecycle(&envelope(&OWNER, "create", Some(BROKER_SIGNER)));
    // Its storage has to be repeated; the sandbox runs.
    let w = world();
    w.repo
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&SEAL)
        .unwrap()
        .storage_stage = StageStatus::NotStarted;
    let (status, answer) = w.post("/retry", body()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(w.broker.calls().is_empty());

    let w = world();
    lost_its_sandbox(&w);
    let (status, answer) = w.post("/retry", body()).await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED, "{answer}");
    assert_eq!(w.broker.calls(), asked_before_an_order(me));

    for (is_minted, uri) in [(false, "https://uri"), (true, ""), (true, "https://uri")] {
        let w = world();
        lost_its_sandbox(&w);
        {
            let mut rows = w.repo.by_seal.lock().unwrap();
            let clone = rows.get_mut(&SEAL).unwrap();
            clone.clone_params = Some(attestor_shared::types::CloneRetryParams {
                source_seal_id: B256::repeat_byte(9),
                name: "c".into(),
                description: String::new(),
                image: None,
                authorization: Default::default(),
                owner_signer: None,
            });
            clone.agent_uri = uri.into();
            clone.mint_stage = if is_minted {
                StageStatus::Confirmed { at: Utc::now() }
            } else {
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "no".into(),
                }
            };
        }
        let (status, answer) = w.post("/retry", body()).await;
        let (expected, calls) = if is_minted && !uri.is_empty() {
            (StatusCode::PAYMENT_REQUIRED, asked_before_an_order(me))
        } else {
            (StatusCode::ACCEPTED, vec![])
        };
        assert_eq!((status, w.broker.calls()), (expected, calls), "minted {is_minted}, {uri:?}: {answer}");
    }

    // On the deposit way a retry never asked beforehand.
    let mut w = world();
    lost_its_sandbox(&w);
    w.state.cfg.sandbox_serving_addr = Some(Address::repeat_byte(8));
    w.chain.set_sandbox_balance(U256::ZERO);
    let envelope = envelope(&OWNER, "create", Some(DEPOSIT));
    let (status, answer) = w.post("/retry", lifecycle(&envelope)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
}

#[tokio::test]
async fn what_the_broker_cannot_say_does_not_hold_up_an_order() {
    for op in ["grant", "payer_account"] {
        for (status, code) in [(502, "registry_unavailable"), (503, "account_unavailable")] {
            let w = world();
            w.allow(wallet(&OWNER));
            w.broker.refuse(op, status, code, "");
            let (status, answer) = create_for_the_broker(&w, Route::Reset).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{op} {code}: {answer}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_broker_that_never_answers_holds_up_a_preflight_for_ten_seconds() {
    let w = world();
    w.broker.silent.store(true, Ordering::SeqCst);
    let asked = Instant::now();
    super::preflight::check_payer_ready(
        &w.state,
        wallet(&OWNER),
        attestor_shared::sandbox_ways::Way::Account,
    )
    .await
    .expect("an answer that cannot be had lets the request through");
    assert_eq!(asked.elapsed().as_secs(), 10, "both questions at once");
}

#[tokio::test]
async fn only_who_pays_from_a_deposit_acknowledges_and_only_the_provider() {
    let nothing_acked = |state: &mut AppState| {
        state.cfg.tapp_registry_addr = Address::repeat_byte(9);
        state.cfg.app_id = Some("attestor-app".into());
        state.cfg.kms_app_id = Some("kms-app".into());
        state.cfg.sandbox_app_id = Some("deposit-app".into());
        let chain = attestor_shared::mocks::ConfigurableChain::new();
        chain.set_acked(false);
        state.chain = Arc::new(chain);
    };
    let me = wallet(&OWNER);
    use super::preflight::{check_cloner_ready, check_payer_ready};
    use attestor_shared::sandbox_ways::Way;

    let mut both = world();
    both.allow(me);
    nothing_acked(&mut both.state);
    let mut deposit_only = world_without_a_broker();
    nothing_acked(&mut deposit_only.state);
    for w in [&both, &deposit_only] {
        let (_, config) = w.get("/config").await;
        assert_eq!(config["deposit_ack_app_ids"], json!(["deposit-app"]));
    }
    let (both, deposit_only) = (&both.state, &deposit_only.state);
    check_payer_ready(both, me, Way::Account)
        .await
        .expect("a 0G account pays");
    check_cloner_ready(both, me)
        .await
        .expect("whoever brings the clone online is asked then");
    for (name, answer) in [
        ("deposit", check_payer_ready(both, me, Way::Deposit).await),
        (
            "deposit, no broker",
            check_payer_ready(deposit_only, me, Way::Deposit).await,
        ),
        (
            "clone, no broker",
            check_cloner_ready(deposit_only, me).await,
        ),
    ] {
        let missing = answer.expect_err(name);
        assert_eq!(missing.code, "trust_roots_not_acked", "{name}");
        assert!(missing.message.contains("deposit-app"), "{name}");
        for other in ["attestor-app", "kms-app"] {
            assert!(!missing.message.contains(other), "{name} names {other}");
        }
    }
}

#[tokio::test]
async fn a_clone_needs_no_deposit_where_there_are_two_ways_to_pay() {
    let me = wallet(&OWNER);
    let poor = |state: &mut AppState| {
        state.cfg.sandbox_serving_addr = Some(Address::repeat_byte(8));
        let chain = attestor_shared::mocks::ConfigurableChain::new();
        chain.set_sandbox_balance(U256::ZERO);
        state.chain = Arc::new(chain);
    };
    let mut both = world();
    poor(&mut both.state);
    super::preflight::check_cloner_ready(&both.state, me)
        .await
        .expect("a clone creates no sandbox");
    let mut deposit_only = world_without_a_broker();
    poor(&mut deposit_only.state);
    let error = super::preflight::check_cloner_ready(&deposit_only.state, me)
        .await
        .expect_err("as it is today");
    assert_eq!(error.code, "insufficient_sandbox_balance");
}

// ── Starts ────────────────────────────────────────────────────────────

fn session_headers(owner: &[u8; 32], holder: &[u8; 32]) -> HeaderMap {
    let now = Utc::now().timestamp();
    let record = DelegationWire {
        owner: wallet(owner),
        holder: wallet(holder),
        kind: "session".into(),
        agents: vec![],
        permissions: SESSION_PRESET.iter().map(|p| p.as_str().into()).collect(),
        expires_at: now + 86_400,
        issued_at: now,
        id: B256::repeat_byte(0xd1),
    };
    let digest = record.signing_hash(1, Address::ZERO).unwrap();
    let signature: Vec<u8> = key(owner).sign_hash_sync(&digest).unwrap().into();
    let mut headers = HeaderMap::new();
    let record = B64.encode(serde_json::to_vec(&record).unwrap());
    headers.insert("X-Delegation-Record", record.parse().unwrap());
    let signature = format!("0x{}", hex::encode(signature));
    headers.insert("X-Delegation-Signature", signature.parse().unwrap());
    headers
}

async fn start_as(w: &World, signer: &[u8; 32]) -> (StatusCode, Value) {
    let envelope = envelope(signer, "start", Some(BROKER_SIGNER));
    let headers = if *signer == HOLDER {
        session_headers(&OWNER, &HOLDER)
    } else {
        HeaderMap::new()
    };
    w.call("POST", "/start", headers, Some(lifecycle(&envelope)))
        .await
}

#[tokio::test]
async fn a_start_needs_the_payers_grant_for_it() {
    let me = wallet(&OWNER);
    for signer in [&OWNER, &HOLDER] {
        for actions in [vec![], vec!["create", "stop"]] {
            let w = world();
            w.bought_by(me).await;
            if !actions.is_empty() {
                w.broker.allow(me, &actions, Utc::now().timestamp() + 600);
            }
            let (status, answer) = start_as(&w, signer).await;
            assert_eq!(status, StatusCode::CONFLICT, "{actions:?}: {answer}");
            assert_eq!(answer["error"]["code"], "sandbox_grant_missing");
            assert_eq!(answer["way"], "account");
            assert_eq!(answer["action"], "start");
            assert_eq!(w.jobs(), 0);
        }
        let w = world();
        w.bought_by(me).await;
        w.broker.allow(me, &["start"], Utc::now().timestamp() + 600);
        let (status, answer) = start_as(&w, signer).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(w.broker.calls(), vec![BrokerCall::Grant(me)]);
        assert!(
            w.deposit.calls.lock().unwrap().is_empty(),
            "the deposit provider is not asked"
        );
    }
}

#[tokio::test]
async fn only_the_payers_own_start_goes_on_when_the_grant_cannot_be_read() {
    for (signer, want) in [
        (&OWNER, StatusCode::ACCEPTED),
        (&HOLDER, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let w = world();
        w.bought_by(wallet(&OWNER)).await;
        w.broker.refuse("grant", 502, "registry_unavailable", "");
        let (status, answer) = start_as(&w, signer).await;
        assert_eq!(status, want, "{answer}");
        assert_eq!(w.jobs(), usize::from(want == StatusCode::ACCEPTED));
    }
}

#[tokio::test]
async fn a_holder_starts_only_what_the_owner_who_let_them_pays_for() {
    let w = world();
    w.bought_by(SOMEBODY).await;
    w.allow(SOMEBODY);
    w.allow(wallet(&OWNER));
    let (status, answer) = start_as(&w, &HOLDER).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["error"]["code"], "not_the_payer");
    let message = answer["error"]["message"].as_str().unwrap();
    assert!(message.contains(&SOMEBODY.to_string()), "{message}");
}

#[tokio::test]
async fn an_operator_cannot_start_what_the_owner_pays_for() {
    let w = world();
    w.appoint().await;
    w.bought_by(wallet(&OWNER)).await;
    w.allow(wallet(&OWNER));
    w.allow(wallet(&OPERATOR));
    let (status, answer) = start_as(&w, &OPERATOR).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["error"]["code"], "not_the_payer");
    assert_eq!(w.jobs(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_start_waits_ten_seconds_for_the_grant() {
    for (signer, want) in [
        (&OWNER, StatusCode::ACCEPTED),
        (&HOLDER, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let w = world();
        w.bought_by(wallet(&OWNER)).await;
        w.broker.takes.lock().unwrap().insert("grant", NEVER);
        let asked = Instant::now();
        let answer = within_an_hour(start_as(&w, signer)).await;
        assert_eq!(answer.0, want, "{}", answer.1);
        assert_eq!(asked.elapsed().as_secs(), 10);
    }
}

#[tokio::test]
async fn a_sandbox_that_cannot_be_resumed_is_said_to_be_so_before_a_grant_is_asked_for() {
    let w = world();
    w.bought_by(wallet(&OWNER)).await;
    w.repo
        .boot_authorizations
        .lock()
        .unwrap()
        .get_mut(&SEAL)
        .unwrap()
        .ticket_issued_at = None;
    let (status, answer) = start_as(&w, &OWNER).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["error"]["code"], "conflict", "{answer}");
    assert!(w.broker.calls().is_empty());
}

#[tokio::test]
async fn a_holder_stops_a_sandbox_without_a_grant_at_the_broker() {
    let w = world();
    w.bought_by(wallet(&OWNER)).await;
    let envelope = envelope(&HOLDER, "stop", Some(BROKER_SIGNER));
    let (status, answer) = w
        .call(
            "POST",
            "/stop",
            session_headers(&OWNER, &HOLDER),
            Some(lifecycle(&envelope)),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert!(w.broker.calls().is_empty());
    assert!(w.deposit.calls.lock().unwrap().is_empty());
}

// ── Grants ────────────────────────────────────────────────────────────

const GRANT_BODY: &str = r#"{"actions":["create","start"],"valid_until":1900000000}"#;

fn grant_envelope(provider: Address, revoke: bool) -> SandboxEnvelope {
    let body = if revoke { "" } else { GRANT_BODY };
    let action = if revoke {
        format!("DELETE:/api/grants/{APP:#x}")
    } else {
        "POST:/api/grants".into()
    };
    let mut message = request(&action, Some(provider));
    message["resource_id"] = json!(format!("{APP:#x}"));
    message["body_sha256"] = json!(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body)));
    signed_request(&OWNER, message)
}

async fn send_grant(w: &World, envelope: &SandboxEnvelope, revoke: bool) -> (StatusCode, Value) {
    let method = if revoke { "DELETE" } else { "POST" };
    let body = json!({ "sandbox_envelope": envelope, "body": GRANT_BODY });
    w.call(method, "/sandbox-grant", HeaderMap::new(), Some(body))
        .await
}

#[tokio::test]
async fn a_grant_goes_to_the_seller_it_names_as_it_was_signed() {
    for revoke in [false, true] {
        let w = world();
        *w.broker.relay_answer.lock().unwrap() = (200, r#"{"at":"the broker"}"#.into());
        *w.deposit.relay_grant_response.lock().unwrap() =
            (200, r#"{"at":"the deposit provider"}"#.into());

        let envelope = grant_envelope(BROKER_SIGNER, revoke);
        let (status, answer) = send_grant(&w, &envelope, revoke).await;
        assert_eq!(
            (status, &answer["at"]),
            (StatusCode::OK, &json!("the broker"))
        );
        assert_eq!(
            w.broker.calls(),
            vec![BrokerCall::RelayGrant {
                wallet: envelope.wallet_address,
                signed_message_b64: envelope.signed_message_b64.clone(),
                signature: envelope.wallet_signature.clone(),
                body: (!revoke).then(|| GRANT_BODY.to_string()),
                revoke,
            }]
        );
        assert!(w.deposit.relayed_grants.lock().unwrap().is_empty());

        let (status, answer) = send_grant(&w, &grant_envelope(DEPOSIT, revoke), revoke).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["at"], "the deposit provider");
        assert_eq!(w.broker.calls().len(), 1);

        let (status, answer) = send_grant(&w, &grant_envelope(THIRD, revoke), revoke).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(w.broker.calls().len(), 1);
        assert_eq!(w.deposit.relayed_grants.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_refused_grant_is_handed_on_as_the_broker_said_it() {
    let w = world();
    *w.broker.relay_answer.lock().unwrap() = (403, r#"{"error":"grantee_not_allowed"}"#.into());
    let (status, answer) = send_grant(&w, &grant_envelope(BROKER_SIGNER, false), false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(answer, json!({ "error": "grantee_not_allowed" }));
}

#[tokio::test]
async fn a_grant_nobody_signed_reaches_no_seller() {
    for revoke in [false, true] {
        let w = world();
        let mut envelope = grant_envelope(BROKER_SIGNER, revoke);
        envelope.wallet_address = SOMEBODY;
        let (status, answer) = send_grant(&w, &envelope, revoke).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
        assert!(w.broker.calls().is_empty());
    }
}

#[tokio::test]
async fn a_grant_that_is_not_what_was_signed_reaches_no_seller() {
    let edits: [(&str, bool, fn(&mut Value)); 7] = [
        ("another body", false, |m| {
            m["body_sha256"] = json!("00".repeat(32))
        }),
        ("no body hash", true, |m| m["body_sha256"] = Value::Null),
        ("another grantee", false, |m| {
            m["resource_id"] = json!(format!("{SOMEBODY:#x}"))
        }),
        ("another grantee to revoke", true, |m| {
            m["resource_id"] = json!(format!("{SOMEBODY:#x}"));
            m["action"] = json!(format!("DELETE:/api/grants/{SOMEBODY:#x}"));
        }),
        ("another action", false, |m| {
            m["action"] = json!("POST:/api/sandbox")
        }),
        ("another action to revoke", true, |m| {
            m["action"] = json!(format!("DELETE:/api/grants/{SOMEBODY:#x}"))
        }),
        ("an old signature", false, |m| m["action"] = json!("grant")),
    ];
    for seller in [BROKER_SIGNER, DEPOSIT] {
        for (name, revoke, edit) in edits {
            let w = world();
            let envelope = grant_envelope(seller, revoke);
            let mut message: Value =
                serde_json::from_slice(&B64.decode(&envelope.signed_message_b64).unwrap()).unwrap();
            edit(&mut message);
            let envelope = signed_request(&OWNER, message);
            let (status, answer) = send_grant(&w, &envelope, revoke).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{seller} {name}: {answer}"
            );
            assert!(w.broker.calls().is_empty(), "{seller} {name}");
            assert!(w.deposit.relayed_grants.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_grant_waits_for_a_silent_broker_no_longer_than_the_broker_takes() {
    let me = wallet(&OWNER);
    for revoke in [false, true] {
        for (hangs, seconds, says) in [
            ("identity", 10, "not available"),
            ("relay_grant", 20, "may have"),
        ] {
            let w = world();
            w.broker.takes.lock().unwrap().insert(hangs, NEVER);
            let envelope = grant_envelope(BROKER_SIGNER, revoke);
            let asked = Instant::now();
            let (status, answer) = within_an_hour(send_grant(&w, &envelope, revoke)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
            assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");
            let message = answer["error"]["message"].as_str().unwrap();
            assert!(message.contains(says), "{hangs}: {message}");
            assert_eq!(asked.elapsed().as_secs(), seconds, "{hangs}");
        }
        // Nobody waits for a request that nobody signed.
        let w = world();
        w.broker.silent.store(true, Ordering::SeqCst);
        let mut forged = grant_envelope(BROKER_SIGNER, revoke);
        forged.wallet_address = SOMEBODY;
        let asked = Instant::now();
        let (status, _) = within_an_hour(send_grant(&w, &forged, revoke)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(asked.elapsed().as_secs(), 0);
    }
    let w = world();
    w.broker.takes.lock().unwrap().insert("grant", NEVER);
    let asked = Instant::now();
    let uri = format!("/sandbox-grant?owner={me:#x}&way=account");
    let (status, answer) = within_an_hour(w.get(&uri)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(asked.elapsed().as_secs(), 10);
}

fn account_question(edit: impl FnOnce(&mut Value)) -> SandboxEnvelope {
    let mut message = request("GET:/v1/account", Some(BROKER_SIGNER));
    message["resource_id"] = json!("");
    message["body_sha256"] = json!(hex::encode(<sha2::Sha256 as sha2::Digest>::digest("")));
    edit(&mut message);
    signed_request(&OWNER, message)
}

async fn ask_account(w: &World, envelope: &SandboxEnvelope) -> (StatusCode, Value) {
    let body = json!({ "sandbox_envelope": envelope });
    w.call("POST", "/sandbox-account", HeaderMap::new(), Some(body))
        .await
}

#[tokio::test]
async fn a_wallet_that_asks_about_its_account_gets_the_brokers_answer_whatever_it_is() {
    for (status, answer) in [
        (200, json!({ "account_id": "a", "serve": false, "reason": "no_funds", "balance_micros": 0 })),
        (403, json!({ "error": "unknown_key" })),
        (429, json!({ "error": "busy" })),
        (503, json!({ "error": "account_unavailable" })),
    ] {
        let w = world();
        *w.broker.relay_answer.lock().unwrap() = (status, answer.to_string());
        let envelope = account_question(|_| {});
        assert_eq!(
            ask_account(&w, &envelope).await,
            (StatusCode::from_u16(status).unwrap(), answer)
        );
        assert_eq!(
            w.broker.calls(),
            vec![BrokerCall::RelayAccount {
                wallet: envelope.wallet_address,
                signed_message_b64: envelope.signed_message_b64.clone(),
                signature: envelope.wallet_signature.clone(),
            }]
        );
    }
}

#[tokio::test]
async fn a_question_about_an_account_that_is_none_reaches_nobody() {
    let edits: [(&str, fn(&mut Value)); 4] = [
        ("another action", |m| m["action"] = json!("GET:/api/sandbox")),
        ("an action with a query", |m| m["action"] = json!("GET:/v1/account?on_behalf_of=0x1")),
        ("a body", |m| m["body_sha256"] = json!("ab".repeat(32))),
        ("no body hash", |m| {
            m.as_object_mut().unwrap().remove("body_sha256");
        }),
    ];
    let w = world();
    for (name, edit) in edits {
        let (status, answer) = ask_account(&w, &account_question(edit)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {answer}");
    }
    let mut forged = account_question(|_| {});
    forged.wallet_address = SOMEBODY;
    let (status, answer) = ask_account(&w, &forged).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert!(w.broker.calls().is_empty());

    let (status, answer) = ask_account(&world_without_a_broker(), &account_question(|_| {})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
}

#[tokio::test(start_paused = true)]
async fn a_question_about_an_account_waits_ten_seconds_for_a_broker_and_names_no_address() {
    let w = world();
    w.broker.takes.lock().unwrap().insert("relay_account", NEVER);
    let asked = Instant::now();
    let (status, answer) = within_an_hour(ask_account(&w, &account_question(|_| {}))).await;
    assert_eq!((status, asked.elapsed().as_secs()), (StatusCode::SERVICE_UNAVAILABLE, 10));
    assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");

    let w = world();
    *w.broker.relay_answer.lock().unwrap() = (502, "<html>http://10.0.0.1:8444</html>".into());
    let (status, answer) = ask_account(&w, &account_question(|_| {})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!answer.to_string().contains("10.0.0.1"), "{answer}");
}

#[tokio::test]
async fn a_grant_waits_for_nobody_while_its_seller_is_down() {
    for revoke in [false, true] {
        let w = world();
        w.broker.down.store(true, Ordering::SeqCst);
        let (status, answer) = send_grant(&w, &grant_envelope(BROKER_SIGNER, revoke), revoke).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
        assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");
        let (status, answer) = send_grant(&w, &grant_envelope(DEPOSIT, revoke), revoke).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
}

#[tokio::test]
async fn a_page_reads_the_grant_of_either_seller() {
    let me = wallet(&OWNER);
    let w = world();
    w.broker
        .allow(me, &["create"], Utc::now().timestamp() + 600);
    w.deposit.grants.lock().unwrap().insert(
        (me, APP),
        SandboxGrant {
            owner: format!("{me:#x}"),
            grantee: format!("{APP:#x}"),
            actions: vec!["stop".into()],
            valid_until: 0,
            created_at: 1,
        },
    );
    for (way, action) in [
        ("", "stop"),
        ("&way=deposit", "stop"),
        ("&way=account", "create"),
    ] {
        let (status, answer) = w.get(&format!("/sandbox-grant?owner={me:#x}{way}")).await;
        assert_eq!(status, StatusCode::OK, "{way}: {answer}");
        assert_eq!(answer["grant"]["actions"], json!([action]), "{way}");
        assert_eq!(answer["grantee"], format!("{APP:#x}"), "{way}");
    }
    let (status, answer) = w
        .get(&format!("/sandbox-grant?owner={SOMEBODY:#x}&way=account"))
        .await;
    assert_eq!((status, &answer["grant"]), (StatusCode::OK, &Value::Null));
    let (status, _) = w
        .get(&format!("/sandbox-grant?owner={me:#x}&way=both"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    w.broker.down.store(true, Ordering::SeqCst);
    let (status, answer) = w
        .get(&format!("/sandbox-grant?owner={me:#x}&way=account"))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");
    let (status, _) = w.get(&format!("/sandbox-grant?owner={me:#x}")).await;
    assert_eq!(status, StatusCode::OK, "the other seller answers");

    let w = world_without_a_broker();
    let (status, _) = w
        .get(&format!("/sandbox-grant?owner={me:#x}&way=account"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ── What clients read ─────────────────────────────────────────────────

#[tokio::test(start_paused = true)]
async fn the_config_shows_whom_to_sign_for_and_waits_two_seconds_at_most() {
    let w = world_without_a_broker();
    let (_, answer) = w.get("/config").await;
    assert!(answer.get("sandbox_broker").is_none(), "{answer}");

    let w = world();
    let (status, answer) = w.get("/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        answer["sandbox_broker"],
        json!({
            "app_id": BROKER_APP,
            "url": "https://broker.test",
            "signer": format!("{BROKER_SIGNER:#x}"),
        })
    );

    let w = world();
    w.broker.silent.store(true, Ordering::SeqCst);
    let asked = Instant::now();
    let pages = futures::future::join_all((0..40).map(|_| w.get("/config"))).await;
    for (status, answer) in pages {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["sandbox_broker"]["app_id"], BROKER_APP);
        assert_eq!(answer["sandbox_broker"]["signer"], Value::Null);
    }
    assert_eq!(asked.elapsed().as_secs(), 2, "all of them together");
    w.broker.silent.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (_, answer) = w.get("/config").await;
    assert_eq!(
        answer["sandbox_broker"]["signer"],
        format!("{BROKER_SIGNER:#x}")
    );
}

#[tokio::test(start_paused = true)]
async fn visitors_who_leave_hold_up_nobody_behind_them() {
    let w = world();
    w.broker.silent.store(true, Ordering::SeqCst);
    let leaving = futures::future::join_all(
        (0..20).map(|_| tokio::time::timeout(Duration::from_millis(1900), w.get("/config"))),
    );
    let asked = Instant::now();
    let staying = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        w.get("/config").await
    };
    let (_, (status, answer)) = tokio::join!(leaving, within_an_hour(staying));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["sandbox_broker"]["signer"], Value::Null);
    let waited = asked.elapsed().as_millis();
    assert!(waited <= 2100, "waited {waited} ms");
    let again = Instant::now();
    w.get("/config").await;
    assert_eq!(again.elapsed().as_millis(), 0, "the answer stands for a while");
}

#[tokio::test(start_paused = true)]
async fn the_config_names_no_signer_once_the_broker_is_gone() {
    let w = world();
    let signer = || async { w.get("/config").await.1["sandbox_broker"]["signer"].clone() };
    assert_eq!(signer().await, format!("{BROKER_SIGNER:#x}"));
    w.broker.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert_eq!(signer().await, format!("{BROKER_SIGNER:#x}"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(signer().await, Value::Null);
}

fn owner_headers(owner: &[u8; 32]) -> HeaderMap {
    let message = format!(
        "0GDeployments:{:#x}:{}",
        wallet(owner),
        Utc::now().timestamp()
    );
    let digest = B256::from(eip191_digest(message.as_bytes()));
    let signature: Vec<u8> = key(owner).sign_hash_sync(&digest).unwrap().into();
    let mut headers = HeaderMap::new();
    headers.insert("X-Auth-Message", message.parse().unwrap());
    let signature = format!("0x{}", hex::encode(signature));
    headers.insert("X-Auth-Signature", signature.parse().unwrap());
    headers
}

#[tokio::test]
async fn an_owner_sees_who_pays_and_where_it_runs_for_the_price_of_one_query() {
    let me = wallet(&OWNER);
    let w = world();
    w.bought_by(me).await;
    for i in 1..40u8 {
        let mut agent = deployment_fixture(B256::repeat_byte(i));
        agent.owner = me;
        agent.agent_id = Some(U256::from(100 + i));
        agent.sandbox_id = match i % 3 {
            0 => None,
            1 => Some(format!("deposit-{i}")),
            _ => Some(format!("account-{i}")),
        };
        if i % 3 == 2 {
            let id = agent.sandbox_id.clone().unwrap();
            w.placements
                .record(&placement(&id, SOMEBODY))
                .await
                .unwrap();
        }
        w.repo.seed(agent);
    }
    let uri = format!("/deployments?owner={me:#x}");
    let (status, answer) = w.call("GET", &uri, owner_headers(&OWNER), None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let agents = answer.as_array().unwrap();
    assert_eq!(agents.len(), 40);
    for agent in agents {
        let want = match agent["sandbox_id"].as_str() {
            Some(SANDBOX) => shown(SANDBOX, me),
            Some(id) if id.starts_with("account-") => shown(id, SOMEBODY),
            _ => Value::Null,
        };
        assert_eq!(agent.get("placement"), Some(&want), "{agent}");
    }
    assert_eq!(w.placements.lists.load(Ordering::SeqCst), 1);
    assert_eq!(w.placements.single.load(Ordering::SeqCst), 0);
    assert!(w.broker.calls().is_empty());
    assert!(w.deposit.calls.lock().unwrap().is_empty());

    let (status, answer) = w.get("/deployments").await;
    assert_eq!(status, StatusCode::OK);
    let public = answer.to_string();
    for private in ["placement", "provider.test", PROVIDER_APP, "sandbox_way"] {
        assert!(
            !public.contains(private),
            "{private} is the owner's to know"
        );
    }
}

fn shown(sandbox_id: &str, payer: Address) -> Value {
    json!({
        "payer": payer,
        "provider_app_id": PROVIDER_APP,
        "preview_urls": { "8080": format!("https://8080-{sandbox_id}.provider.test") },
        "hourly_micros": Value::Null,
        "stopped_hourly_micros": Value::Null,
    })
}

#[tokio::test]
async fn whoever_reads_one_agent_learns_whom_to_sign_for_and_no_more() {
    let uri = format!("/deployment/{SEAL:#x}");
    let w = world();
    let (status, deposit) = w.get(&uri).await;
    assert_eq!(status, StatusCode::OK, "{deposit}");
    assert_eq!(deposit["sandbox_way"], "deposit");

    w.bought_by(SOMEBODY).await;
    let (_, account) = w.get(&uri).await;
    assert_eq!(account["sandbox_way"], "account");
    let mut same = account.clone();
    same["sandbox_way"] = json!("deposit");
    assert_ne!(same["stamp"], deposit["stamp"], "what is shown has changed");
    same["stamp"] = deposit["stamp"].clone();
    assert_eq!(
        same.as_object_mut().unwrap().remove("preview_urls"),
        Some(json!({ "8080": format!("https://8080-{SANDBOX}.provider.test") })),
        "where it answers, as everybody can read in the agent's card"
    );
    assert_eq!(same, deposit, "nothing else tells the two apart");

    w.repo
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&SEAL)
        .unwrap()
        .sandbox_id = None;
    let (_, none) = w.get(&uri).await;
    assert!(none.get("sandbox_way").is_none(), "{none}");
    assert!(none.get("preview_urls").is_none(), "{none}");
}

#[tokio::test]
async fn a_sandbox_stays_the_accounts_when_the_broker_is_no_longer_in_use() {
    let uri = format!("/deployment/{SEAL:#x}");
    let gone = world_without_a_broker();
    gone.bought_by(SOMEBODY).await;
    let other = world();
    let mut elsewhere = placement(SANDBOX, SOMEBODY);
    elsewhere.broker_app_id = "the broker before".into();
    other.placements.record(&elsewhere).await.unwrap();
    for w in [gone, other] {
        let (_, answer) = w.get(&uri).await;
        assert_eq!(answer["sandbox_way"], "account", "{answer}");
    }
}

// ── Who waits for the broker ──────────────────────────────────────────

#[tokio::test(start_paused = true)]
async fn a_probe_waits_ten_seconds_for_the_broker_and_as_before_for_the_deposit_provider() {
    let w = world();
    w.deposit.silent.store(true, Ordering::SeqCst);
    let probe = || w.post("/probe", json!({ "seal_id": SEAL }));
    tokio::time::timeout(Duration::from_secs(60), probe())
        .await
        .expect_err("a deposit sandbox: no limit of its own");

    w.bought_by(wallet(&OWNER)).await;
    w.broker.takes.lock().unwrap().insert("get", NEVER);
    let asked = Instant::now();
    let (_, answer) = tokio::time::timeout(Duration::from_secs(60), probe())
        .await
        .unwrap_or_else(|_| panic!("a sandbox of the broker: ten seconds"));
    assert_eq!(asked.elapsed().as_secs(), 10, "{answer}");
}

/// Longer than anybody in a test waits.
const NEVER: Duration = Duration::from_secs(86_400);

/// An hour is "for ever" in a test whose clock runs by itself.
async fn within_an_hour<T>(call: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3600), call)
        .await
        .expect("no answer within an hour")
}

#[tokio::test(start_paused = true)]
async fn a_silent_broker_holds_up_nobody_for_more_than_ten_seconds() {
    for route in Route::ALL {
        let w = world();
        w.bought_by(wallet(&OWNER)).await;
        w.broker.silent.store(true, Ordering::SeqCst);
        w.deposit.identity_silent.store(true, Ordering::SeqCst);
        let envelope = envelope(&OWNER, route.action(), Some(BROKER_SIGNER));
        let asked = Instant::now();
        let request = w.post(route.path(), route.body(&OWNER, &envelope));
        let (status, answer) = within_an_hour(request).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{route:?}: {answer}"
        );
        assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");
        assert_eq!(asked.elapsed().as_secs(), 10, "{route:?}");
        assert_eq!(w.jobs(), 0, "{route:?}");
    }
}

/// Everything a customer of the deposit provider can ask for.
async fn ask_as_a_depositor(w: &World) -> Vec<(String, StatusCode, Value, u64)> {
    let mut answers = Vec::new();
    for route in Route::ALL {
        let envelope = envelope(&OWNER, route.action(), Some(DEPOSIT));
        let asked = Instant::now();
        let request = w.post(route.path(), route.body(&OWNER, &envelope));
        let (status, answer) = within_an_hour(request).await;
        let error = answer.get("error").cloned().unwrap_or(Value::Null);
        answers.push((format!("{route:?}"), status, error, asked.elapsed().as_secs()));
    }
    for revoke in [false, true] {
        let envelope = grant_envelope(DEPOSIT, revoke);
        let asked = Instant::now();
        let (status, answer) = within_an_hour(send_grant(w, &envelope, revoke)).await;
        let error = answer.get("error").cloned().unwrap_or(Value::Null);
        let waited = asked.elapsed().as_secs();
        answers.push((format!("grant, revoke: {revoke}"), status, error, waited));
    }
    answers
}

#[tokio::test(start_paused = true)]
async fn a_depositor_is_answered_as_if_there_were_no_broker() {
    for discovery_fails in [false, true] {
        let before = world_without_a_broker();
        before
            .deposit
            .identity_fails
            .store(discovery_fails, Ordering::SeqCst);
        let before = ask_as_a_depositor(&before).await;
        for (state, set) in [
            ("up", None),
            ("down", Some(false)),
            ("silent", Some(true)),
        ] {
            let w = world();
            w.deposit
                .identity_fails
                .store(discovery_fails, Ordering::SeqCst);
            match set {
                Some(true) => w.broker.silent.store(true, Ordering::SeqCst),
                Some(false) => w.broker.down.store(true, Ordering::SeqCst),
                None => {}
            }
            assert_eq!(
                ask_as_a_depositor(&w).await,
                before,
                "broker {state}, discovery fails: {discovery_fails}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_or_stop_for_nobody_we_know_waits_two_seconds_and_goes_on_as_today() {
    for route in [Route::Start, Route::Stop] {
        let w = world();
        w.broker.silent.store(true, Ordering::SeqCst);
        let envelope = envelope(&OWNER, route.action(), Some(THIRD));
        let asked = Instant::now();
        let (status, answer) =
            within_an_hour(w.post(route.path(), lifecycle(&envelope))).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        assert_eq!(asked.elapsed().as_secs(), 2);
    }
}

#[tokio::test]
async fn a_deposit_provider_that_moved_is_known_by_its_new_address_from_then_on() {
    let w = world();
    *w.deposit.service.lock().unwrap() = Some((THIRD, "https://moved.test".into()));
    let create = || async {
        let envelope = envelope(&OWNER, "create", Some(THIRD));
        w.post("/reset", lifecycle(&envelope)).await
    };
    assert_eq!(create().await.0, StatusCode::ACCEPTED);
    w.broker.down.store(true, Ordering::SeqCst);
    w.deposit.identity_fails.store(true, Ordering::SeqCst);
    let (_, answer) = create().await;
    assert_ne!(
        answer["error"]["code"], "sandbox_broker_unavailable",
        "{answer}"
    );
}

/// The agent's container says that it failed.
fn error_report(w: &World) -> Value {
    const AGENT: [u8; 32] = [0x5e; 32];
    let token = status::new_status_token();
    w.repo
        .status_bindings
        .lock()
        .unwrap()
        .insert(SEAL, status::binding_hash(&token));
    w.repo
        .by_seal
        .lock()
        .unwrap()
        .get_mut(&SEAL)
        .unwrap()
        .agent_seal_addr = wallet(&AGENT);
    let mut report = StatusReport {
        seal_id: SEAL,
        status: ContainerReportStatus::Error,
        error_detail: Some("bootstrap failed".into()),
        status_binding: token,
        settings_digest: None,
        credentials_pending: None,
        agent_seal_signature: Default::default(),
    };
    let digest = keccak256(status::canonical_message(&report).as_bytes());
    let signature: Vec<u8> = key(&AGENT).sign_hash_sync(&digest).unwrap().into();
    report.agent_seal_signature = signature.into();
    serde_json::to_value(report).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_stop_that_takes_long_at_the_broker_is_not_taken_back() {
    let w = world();
    w.bought_by(wallet(&OWNER)).await;
    w.broker.orders.lock().unwrap().insert(
        SANDBOX.into(),
        MockOrder {
            seal_id: SEAL,
            payer: wallet(&OWNER),
            state: "started".into(),
            desired_state: None,
            ordered_at: None,
        },
    );
    let state = || w.broker.orders.lock().unwrap()[SANDBOX].state.clone();
    w.broker
        .takes
        .lock()
        .unwrap()
        .insert("stop", Duration::from_secs(30));
    let asked = Instant::now();
    let (status, answer) = within_an_hour(w.post("/status", error_report(&w))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(asked.elapsed().as_secs(), 10, "the container does not wait");
    assert_eq!(state(), "started");
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(state(), "stopped");
}

#[tokio::test(start_paused = true)]
async fn an_error_report_waits_for_the_deposit_provider_as_before() {
    let w = world();
    w.deposit.silent.store(true, Ordering::SeqCst);
    let report = error_report(&w);
    tokio::time::timeout(Duration::from_secs(60), w.post("/status", report))
        .await
        .expect_err("no limit of its own");
}

// ── Logs ──────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(line);
        Ok(line.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn no_log_line_carries_a_signature_or_what_was_signed() {
    let lines = Lines::default();
    let writer = lines.clone();
    // As long as there is one subscriber, tracing asks only the thread that
    // meets a log line first, and that may be another test's.
    let _second = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .finish(),
    );
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let mut secrets = vec!["sk-of-the-owner".to_string()];
    for down in [false, true] {
        for route in Route::ALL {
            for allowed in [true, false] {
                let w = world();
                w.bought_by(wallet(&OWNER)).await;
                if allowed {
                    w.allow(wallet(&OWNER));
                }
                w.broker.down.store(down, Ordering::SeqCst);
                let mut message = request(route.action(), Some(BROKER_SIGNER));
                if route.action() == "create" {
                    message["payload"]["env"] = json!({ "API_KEY": "sk-of-the-owner" });
                }
                let envelope = signed_request(&OWNER, message);
                w.post(route.path(), route.body(&OWNER, &envelope)).await;
                let grant = grant_envelope(BROKER_SIGNER, false);
                send_grant(&w, &grant, false).await;
                for envelope in [envelope, grant] {
                    secrets.push(envelope.signed_message_b64.clone());
                    secrets.push(hex::encode(&envelope.wallet_signature));
                }
            }
        }
    }
    let log = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("start request"), "the log is captured");
    assert!(log.contains("not authenticated"), "the broker's too");
    for secret in secrets {
        assert!(!log.contains(&secret), "{secret}");
    }
}


const PRICE_UNNAMED: &str =
    "the signed request names no highest price per hour (max_hourly_micros); look at the price and sign again";

#[tokio::test]
async fn a_create_without_a_highest_price_is_refused_by_every_route_that_takes_one() {
    for route in creates() {
        let bad_prices = [
            None,
            Some(json!(0)),
            Some(json!(-1)),
            Some(json!(1.5)),
            Some(json!("100")),
            Some(json!(9007199254740992u64)),
        ];
        for price in bad_prices {
            let w = world();
            w.allow(wallet(&OWNER));
            w.bought_by(wallet(&OWNER)).await;
            if route == Route::Retry {
                lost_its_sandbox(&w);
            }
            let mut message = request("create", Some(BROKER_SIGNER));
            match price.clone() {
                Some(value) => message["payload"]["max_hourly_micros"] = value,
                None => {
                    message["payload"]
                        .as_object_mut()
                        .unwrap()
                        .remove("max_hourly_micros");
                }
            }
            let envelope = signed_request(&OWNER, message);
            let (status, answer) = w.post(route.path(), route.body(&OWNER, &envelope)).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{route:?} {price:?}: {answer}"
            );
            let message = answer["error"]["message"].as_str().unwrap();
            assert_eq!(message, PRICE_UNNAMED, "{route:?} {price:?}");
            assert_eq!(w.jobs(), 0, "{route:?} {price:?}: no job was taken on");
            assert!(
                w.broker
                    .calls()
                    .iter()
                    .all(|call| !matches!(call, BrokerCall::Create { .. })),
                "{route:?} {price:?}: nothing was sent"
            );
        }
        let w = world();
        w.allow(wallet(&OWNER));
        w.bought_by(wallet(&OWNER)).await;
        if route == Route::Retry {
            lost_its_sandbox(&w);
        }
        let mut message = request("create", Some(BROKER_SIGNER));
        message["payload"]["max_hourly_micros"] = json!(1);
        let envelope = signed_request(&OWNER, message);
        let (status, answer) = w.post(route.path(), route.body(&OWNER, &envelope)).await;
        assert_eq!(status, route.done(), "{route:?}: {answer}");
    }
}

#[tokio::test]
async fn the_number_the_payer_signed_reaches_the_broker_as_it_is() {
    let w = world();
    w.allow(wallet(&OWNER));
    w.bought_by(wallet(&OWNER)).await;
    let mut message = request("create", Some(BROKER_SIGNER));
    message["payload"]["max_hourly_micros"] = json!(10800);
    let envelope = signed_request(&OWNER, message);
    let (status, answer) = w.post("/deploy", deploy(&OWNER, "key-1", Some(&envelope))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(w.jobs(), 1, "the job is taken on as it is");
}

#[tokio::test]
async fn the_placement_shows_the_price_the_answer_locked_and_null_where_none_is_known() {
    let me = wallet(&OWNER);
    let w = world();
    let priced = {
        let mut placement = placement(SANDBOX, me);
        placement.hourly_micros = Some(10800);
        placement.stopped_hourly_micros = Some(200);
        placement
    };
    w.placements.record(&priced).await.unwrap();
    let uri = format!("/deployments?owner={me:#x}");
    let (status, answer) = w.call("GET", &uri, owner_headers(&OWNER), None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let agent = answer
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["sandbox_id"] == json!(SANDBOX))
        .expect("the agent");
    assert_eq!(agent["placement"]["hourly_micros"], json!(10800));
    assert_eq!(agent["placement"]["stopped_hourly_micros"], json!(200));

    let w = world();
    let before = {
        let mut placement = placement(SANDBOX, me);
        placement.hourly_micros = None;
        placement.stopped_hourly_micros = None;
        placement
    };
    w.placements.record(&before).await.unwrap();
    let (status, answer) = w.call("GET", &uri, owner_headers(&OWNER), None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let agent = answer
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["sandbox_id"] == json!(SANDBOX))
        .expect("the agent");
    assert_eq!(agent["placement"]["hourly_micros"], Value::Null);
    assert_eq!(agent["placement"]["stopped_hourly_micros"], Value::Null);
}

#[tokio::test]
async fn a_depositor_signs_no_price_and_goes_on_as_before() {
    for price in [None, Some(json!(10800))] {
        let w = world_without_a_broker();
        let mut message = request("create", Some(DEPOSIT));
        match price.clone() {
            Some(value) => message["payload"]["max_hourly_micros"] = value,
            None => {
                message["payload"]
                    .as_object_mut()
                    .unwrap()
                    .remove("max_hourly_micros");
            }
        }
        let envelope = signed_request(&OWNER, message);
        let (status, answer) = w.post("/deploy", deploy(&OWNER, "key-1", Some(&envelope))).await;
        assert_eq!(status, StatusCode::OK, "{price:?}: {answer}");
        assert_eq!(w.jobs(), 1, "{price:?}: the deposit provider judges it");
        assert_eq!(w.broker.calls().len(), 0);
    }
}

fn another_provider(w: &World, app_id: &str) {
    let identity = w
        .providers
        .issuers
        .lock()
        .unwrap()
        .get("provider-app")
        .cloned()
        .unwrap();
    w.providers
        .issuers
        .lock()
        .unwrap()
        .insert(app_id.into(), identity);
}

fn priced(app_id: &str, hourly: Option<i64>, stopped: Option<i64>) -> Offer {
    Offer {
        app_id: app_id.into(),
        url: format!("https://{app_id}.test"),
        listed: true,
        signer: None,
        snapshots: vec![attestor_shared::broker::SnapshotOffer {
            name: "0g-test-sealed".into(),
            image_hash: "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932".into(),
            hourly_micros: hourly,
            stopped_hourly_micros: stopped,
        }],
    }
}

#[tokio::test]
async fn the_offer_route_tells_what_an_agent_costs_now() {
    let w = world();
    another_provider(&w, "prov-b");
    *w.providers.offers.lock().unwrap() = vec![
        priced("provider-app", Some(10800), Some(200)),
        priced("prov-b", Some(21600), Some(500)),
    ];
    let (status, headers, answer) =
        w.call_with_headers("/sandbox-offer?snapshot=0g-test-sealed").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        headers.get("cache-control").unwrap(),
        "max-age=10",
        "{:?}",
        headers
    );
    assert_eq!(
        answer,
        json!({
            "snapshot": "0g-test-sealed",
            "hourly_micros": 10800,
            "stopped_hourly_micros": 200,
            "providers": 2,
        })
    );

    *w.providers.offers.lock().unwrap() = vec![priced("provider-app", None, None)];
    let (status, _, answer) = w.call_with_headers("/sandbox-offer?snapshot=0g-test-sealed").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer,
        json!({
            "snapshot": "0g-test-sealed",
            "hourly_micros": Value::Null,
            "stopped_hourly_micros": Value::Null,
            "providers": 1,
        })
    );

    let (status, _, answer) = w.call_with_headers("/sandbox-offer?snapshot=nobody-has-it").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer,
        json!({
            "snapshot": "nobody-has-it",
            "hourly_micros": Value::Null,
            "stopped_hourly_micros": Value::Null,
            "providers": 0,
        })
    );
}

#[tokio::test]
async fn the_offer_route_without_a_snapshot_answers_the_attestors_own() {
    let w = world();
    *w.providers.offers.lock().unwrap() = vec![priced("provider-app", Some(10800), Some(200))];
    let (status, _, answer) = w.call_with_headers("/sandbox-offer").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["snapshot"], json!("0g-test-sealed"));
    assert_eq!(answer["hourly_micros"], json!(10800));
}

#[tokio::test]
async fn the_offer_route_without_a_broker_or_a_list_is_said_so() {
    let w = world_without_a_broker();
    let (status, answer) = w.get("/sandbox-offer?snapshot=whatever").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");

    let w = world();
    w.providers.down.store(true, Ordering::SeqCst);
    let (status, answer) = w.get("/sandbox-offer?snapshot=whatever").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(answer["error"]["code"], "sandbox_broker_unavailable");
}

#[tokio::test]
async fn the_offer_route_takes_every_name_a_snapshot_may_have() {
    let w = world();
    let longest = "a".repeat(128);
    let too_long = "a".repeat(129);
    for (name, status) in [
        ("Agent_Base.v2", StatusCode::OK),
        ("team/agent:1.0-rc", StatusCode::OK),
        (&longest, StatusCode::OK),
        (&too_long, StatusCode::BAD_REQUEST),
        ("", StatusCode::BAD_REQUEST),
        ("has space", StatusCode::BAD_REQUEST),
        ("inject'; --", StatusCode::BAD_REQUEST),
        ("名", StatusCode::BAD_REQUEST),
    ] {
        let encoded: String = name.bytes().map(|byte| format!("%{byte:02X}")).collect();
        let (got, answer) = w.get(&format!("/sandbox-offer?snapshot={encoded}")).await;
        assert_eq!(got, status, "{name:?}: {answer}");
    }
}

#[tokio::test]
async fn a_thousand_offer_reads_answer_from_the_list_held() {
    let w = Arc::new(world());
    *w.providers.offers.lock().unwrap() = vec![priced("provider-app", Some(10800), Some(200))];
    let callers = (0..1000)
        .map(|_| {
            let w = w.clone();
            tokio::spawn(async move {
                w.call_with_headers("/sandbox-offer?snapshot=0g-test-sealed").await
            })
        })
        .collect::<Vec<_>>();
    for caller in callers {
        let (status, _, answer) = caller.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
}

#[tokio::test]
async fn the_chain_is_asked_for_the_owner_and_no_seller_is_asked_twice() {
    let w = world();
    w.allow(wallet(&OWNER));
    w.bought_by(wallet(&OWNER)).await;
    let before = w.chain.owner_of_calls();
    let (status, _) = start_as(&w, &OWNER).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(w.chain.owner_of_calls() - before, 1);
    assert_eq!(w.placements.single.load(Ordering::SeqCst), 1);
    assert_eq!(w.broker.calls().len(), 1);
}
