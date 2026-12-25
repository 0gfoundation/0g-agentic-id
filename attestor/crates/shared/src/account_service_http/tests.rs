use super::*;
use super::session::unix_now;
use crate::account_service::{AccountError, AccountUser};
use crate::broker_http::standin::{Reaction, Recorded, Standin};
use alloy::primitives::keccak256;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const OWNER_KEY: [u8; 32] = [0x11; 32];
const NOTICES_KEY: [u8; 32] = [0x22; 32];

fn settings(url: &str) -> StorageAccounts {
    StorageAccounts {
        account_url: url.to_string(),
        signin_domain: "console.test".to_string(),
        relayer: "https://storage.test".to_string(),
        payouts: "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b"
            .parse()
            .unwrap(),
        card_micros: 1_000_000,
    }
}

fn quick_limits() -> Limits {
    Limits {
        connect: Duration::from_millis(200),
        call: Duration::from_millis(300),
        step: Duration::from_millis(600),
        body: 4 * 1024 * 1024,
        list: 32 * 1024 * 1024,
        idempotency_pause: Duration::from_millis(5),
        idempotency_tries: 2,
        signin_wait: Duration::from_millis(80),
        session_fresh: 3600,
    }
}

type Override = Box<dyn Fn(&Recorded) -> Option<(u16, String)> + Send + Sync>;

struct Fake {
    routes: Mutex<HashMap<String, std::collections::VecDeque<(u16, String)>>>,
    over: Option<Override>,
    verifies: AtomicUsize,
}

impl Fake {
    fn answer(&self, method: &str, path: &str, body: &[u8]) -> (u16, String) {
        if let Some(over) = &self.over {
            let recorded = Recorded {
                method: method.to_string(),
                path: path.to_string(),
                headers: HashMap::new(),
                body: body.to_vec(),
            };
            if let Some(answer) = over(&recorded) {
                return answer;
            }
        }
        let key = format!("{method} {}", path.split('?').next().unwrap_or(path));
        if let Some(queue) = self.routes.lock().unwrap().get_mut(&key) {
            if queue.len() > 1 {
                return queue.pop_front().unwrap();
            }
            if let Some(answer) = queue.front() {
                return answer.clone();
            }
        }
        match (method, path) {
            ("POST", "/v1/auth/wallet/nonce") => {
                (200, r#"{"nonce":"f77e28c4b34b1a9237e99c8a040c3b66"}"#.into())
            }
            ("POST", "/v1/auth/wallet/verify") => {
                let n = self.verifies.fetch_add(1, Ordering::SeqCst);
                (
                    200,
                    format!(r#"{{"session":"session-{n}","expires_at":{},"user_id":"01a2aca3-4e39-7ca2-9adb-ffcea5a62793","created":true,"email_bound":false}}"#, unix_now() + 7 * 86400),
                )
            }
            ("GET", "/v1/me") => (200, r#"{"user_id":"01a2aca3-4e4b-7795-8fc9-abea511307a1","created_at":0,"email_bound":true,"logins":[],"privy_users":[]}"#.into()),
            ("GET", "/v1/accounts") => (200, r#"{"accounts":[]}"#.into()),
            _ => (404, r#"{"error":{"code":"not_found","message":"no such route"}}"#.into()),
        }
    }
}

struct Rig {
    server: Standin,
    fake: Arc<Fake>,
}

fn rig_with(fake: Arc<Fake>) -> Rig {
    let handler_fake = fake.clone();
    let handler: crate::broker_http::standin::Handler =
        Arc::new(move |recorded: &Recorded| {
            let (status, body) =
                handler_fake.answer(&recorded.method, &recorded.path, &recorded.body);
            Reaction::Answer {
                status,
                body: body.into_bytes(),
            }
        });
    let server = futures::executor::block_on(Standin::start(handler));
    Rig { server, fake }
}

fn rig(routes: &[((&str, &str), Vec<(u16, String)>)]) -> Rig {
    let mut map = HashMap::new();
    for ((method, path), answers) in routes {
        map.insert(format!("{method} {path}"), answers.clone().into());
    }
    let fake = Arc::new(Fake {
        routes: Mutex::new(map),
        over: None,
        verifies: AtomicUsize::new(0),
    });
    rig_with(fake)
}

fn service(rig: &Rig) -> HttpAccountService {
    HttpAccountService::new(&settings(&rig.server.url), 16602, OWNER_KEY, NOTICES_KEY)
        .unwrap()
        .with_limits(quick_limits())
        .unwrap()
}

fn count(rig: &Rig, method: &str, path: &str) -> usize {
    rig.server
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == method && r.path == path)
        .count()
}

fn text(error: &AccountError) -> String {
    format!("{error} {error:?}")
}

fn err_text(result: Result<bool, AccountError>) -> String {
    match result {
        Err(error) => text(&error),
        Ok(_) => panic!("expected an error"),
    }
}

#[tokio::test]
async fn a_fresh_session_signs_in_once_and_is_reused() {
    let rig = rig(&[]);
    let service = service(&rig);
    for _ in 0..3 {
        assert!(service.inner.notices_ready().await.is_ok());
    }
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
    assert_eq!(count(&rig, "GET", "/v1/me"), 3);
    let bound = rig
        .server
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|r| r.path == "/v1/me")
        .map(|r| r.headers["authorization"].clone())
        .unwrap();
    assert!(bound.starts_with("Bearer session-0"));
}

#[tokio::test]
async fn many_calls_at_once_make_one_sign_in() {
    let rig = rig(&[]);
    let service = Arc::new(service(&rig));
    let mut calls = Vec::new();
    for _ in 0..50 {
        let one = service.clone();
        calls.push(tokio::spawn(async move { one.inner.notices_ready().await }));
    }
    for call in calls {
        assert!(call.await.unwrap().is_ok());
    }
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
}

#[tokio::test]
async fn a_session_with_less_than_an_hour_left_is_replaced() {
    let rig = rig(&[]);
    let service = service(&rig);
    service.inner.users[1].sessions.put(session::Session {
        token: "session-old".into(),
        expires_at: unix_now() + 1800,
    });
    assert!(service.inner.notices_ready().await.is_ok());
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
    let bounds: Vec<String> = rig
        .server
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.headers.get("authorization").cloned().unwrap_or_default())
        .collect();
    assert!(bounds.iter().all(|a| a != "Bearer session-old"));
    assert!(bounds.iter().any(|a| a.starts_with("Bearer session-0")));
}

#[tokio::test]
async fn a_refused_session_signs_in_again_and_sends_once_more() {
    let rig = rig(&[
        (("GET", "/v1/me"), vec![
            (
                401,
                r#"{"error":{"code":"invalid_credential","message":"expired"}}"#.into(),
            ),
            (200, r#"{"email_bound":true}"#.into()),
        ]),
    ]);
    let service = service(&rig);
    service.inner.users[1].sessions.put(session::Session {
        token: "session-dead".into(),
        expires_at: unix_now() + 7 * 86400,
    });
    assert_eq!(service.inner.notices_ready().await, Ok(true));
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
    assert_eq!(count(&rig, "GET", "/v1/me"), 2);
}

#[tokio::test]
async fn a_second_401_is_refused() {
    let rig = rig(&[
        (("GET", "/v1/me"), vec![(
            401,
            r#"{"error":{"code":"invalid_credential","message":"expired"}}"#.into(),
        )]),
    ]);
    let service = service(&rig);
    match service.inner.notices_ready().await {
        Err(AccountError::Refused { op, code }) => {
            assert_eq!((op, code.as_str()), ("notices_ready", "invalid_credential"));
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(count(&rig, "GET", "/v1/me"), 2);
}

#[tokio::test]
async fn a_failed_sign_in_holds_the_user_off_but_not_the_other_one() {
    let notices_wallet = session::address_of(&NOTICES_KEY).to_checksum(None);
    let rig = rig_with(Arc::new(Fake {
        routes: Mutex::new(HashMap::new()),
        over: Some(Box::new(move |recorded: &Recorded| {
            if recorded.path == "/v1/auth/wallet/verify"
                && recorded
                    .body
                    .windows(notices_wallet.len())
                    .any(|w| w == notices_wallet.as_bytes())
            {
                return Some((
                    500,
                    r#"{"error":{"code":"boom","message":"down"}}"#.into(),
                ));
            }
            None
        })),
        verifies: AtomicUsize::new(0),
    }));
    let service = service(&rig);
    let first = service.inner.session_of(AccountUser::Notices, "notices_ready").await;
    assert!(matches!(first, Err(AccountError::Unavailable { .. })));
    let calls_before = rig.server.requests.lock().unwrap().len();
    let second = service.inner.session_of(AccountUser::Notices, "notices_ready").await;
    assert!(matches!(
        second,
        Err(AccountError::Unavailable { why, .. }) if why == "sign-in is held off"
    ));
    assert_eq!(rig.server.requests.lock().unwrap().len(), calls_before);
    let owner = service.inner.session_of(AccountUser::Owner, "open").await;
    assert!(owner.is_ok());
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 2);
}

#[tokio::test]
async fn a_call_that_waits_for_an_answer_holds_no_lock() {
    let rig = rig(&[]);
    let service = Arc::new(service(&rig));
    let notices = service.inner.session_of(AccountUser::Notices, "notices_ready").await;
    assert!(notices.is_ok());
    let slow_owner = service.clone();
    let waiter = tokio::spawn(async move {
        let _ = slow_owner
            .inner
            .send(
                AccountUser::Owner,
                "open",
                "GET",
                "/v1/accounts",
                None,
                None,
                200,
                false,
            )
            .await;
    });
    let other = service.inner.notices_ready().await;
    assert!(other.is_ok());
    waiter.await.unwrap();
}

#[test]
fn the_sign_in_message_is_the_recorded_one() {
    let address: alloy::primitives::Address =
        "0xaeA572316038d5C63A8F450b1FB284c870340F05".parse().unwrap();
    let recorded = "console.example.com wants you to sign in with your Ethereum account:\n0xaeA572316038d5C63A8F450b1FB284c870340F05\n\nSign in to 0G Account.\n\nURI: https://console.example.com\nVersion: 1\nChain ID: 16602\nNonce: f77e28c4b34b1a9237e99c8a040c3b66\nIssued At: 2026-12-25T09:58:33Z";
    let unix = chrono::DateTime::parse_from_rfc3339("2026-12-25T09:58:33Z")
        .unwrap()
        .timestamp();
    let built = session::signin_message(
        "console.example.com",
        address,
        16602,
        "f77e28c4b34b1a9237e99c8a040c3b66",
        unix,
    );
    assert_eq!(built, recorded);
    assert!(!built.ends_with('\n'));
}

#[test]
fn the_recorded_sign_in_signature_belongs_to_the_recorded_address() {
    let recorded = "console.example.com wants you to sign in with your Ethereum account:\n0xaeA572316038d5C63A8F450b1FB284c870340F05\n\nSign in to 0G Account.\n\nURI: https://console.example.com\nVersion: 1\nChain ID: 16602\nNonce: f77e28c4b34b1a9237e99c8a040c3b66\nIssued At: 2026-12-25T09:58:33Z";
    let recorded_signature = "f85751db8ac30038d8a2c478ac867b0e459ab231106fa01aaba56863e03d872c4617d5d27e1710717a97a8e7fbe050faaf53194366f32cf24ff9e8c7980b03d91b";
    let bytes: Vec<u8> = (0..recorded_signature.len() / 2)
        .map(|i| u8::from_str_radix(&recorded_signature[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{}", recorded.len(), recorded);
    let digest = keccak256(prefixed.as_bytes()).0;
    let recovered =
        crate::crypto::recover_prehash_signer(&digest, &bytes).unwrap();
    assert_eq!(
        recovered,
        "0xaeA572316038d5C63A8F450b1FB284c870340F05"
            .parse::<alloy::primitives::Address>()
            .unwrap()
    );
}

#[test]
fn our_signature_carries_the_key_address_with_v_27_or_28() {
    let key = [0x42; 32];
    let text = "some message";
    let signed = session::eip191(&key, text);
    let bytes: Vec<u8> = (2..signed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&signed[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(bytes.len(), 65);
    assert!(matches!(bytes[64], 27 | 28));
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{}", text.len(), text);
    let digest = keccak256(prefixed.as_bytes()).0;
    let recovered = crate::crypto::recover_prehash_signer(&digest, &bytes).unwrap();
    assert_eq!(recovered, session::address_of(&key));
}

#[tokio::test]
async fn the_answer_table_is_mapped() {
    fn refused_with(code: &'static str) -> impl Fn(&AccountError) -> bool {
        move |e: &AccountError| matches!(e, AccountError::Refused { code: c, .. } if c == code)
    }
    fn unavailable_with(why: &'static str) -> impl Fn(&AccountError) -> bool {
        move |e: &AccountError| matches!(e, AccountError::Unavailable { why: w, .. } if w == why)
    }
    let rows: Vec<(&str, Vec<(u16, String)>, Box<dyn Fn(&AccountError) -> bool>)> = vec![
        ("key_taken", vec![(409, r#"{"error":{"code":"key_taken","message":""}}"#.into())], Box::new(|e| matches!(e, AccountError::KeyTaken))),
        ("already_sponsored", vec![(409, r#"{"error":{"code":"already_sponsored","message":""}}"#.into())], Box::new(|e| matches!(e, AccountError::OtherCard))),
        ("429", vec![(429, String::new())], Box::new(unavailable_with("status 429"))),
        ("500", vec![(500, String::new())], Box::new(unavailable_with("status 500"))),
        ("another 2xx", vec![(201, String::new())], Box::new(unavailable_with("status 201"))),
        ("not json", vec![(200, "not json".into())], Box::new(unavailable_with("the answer cannot be read"))),
        ("4xx with code", vec![(400, r#"{"error":{"code":"invalid_json","message":""}}"#.into())], Box::new(refused_with("invalid_json"))),
        ("4xx without code", vec![(404, String::new())], Box::new(refused_with("http_404"))),
    ];
    for (name, answers, check) in rows {
        let rig = rig(&[(("GET", "/v1/me"), answers)]);
        let service = service(&rig);
        let result = service.inner.notices_ready().await;
        let matched = match result {
            Err(ref error) => check(error),
            Ok(_) => false,
        };
        assert!(matched, "{name}");
    }
    let rig = redirect_rig();
    let service = service(&rig);
    let result = service.inner.notices_ready().await;
    assert!(matches!(result, Err(AccountError::Unavailable { why, .. }) if why == "status 302"));
}

fn redirect_rig() -> Rig {
    let handler: crate::broker_http::standin::Handler = Arc::new(|_: &Recorded| {
        Reaction::Redirect {
            to: "https://elsewhere.test/v1/me".into(),
        }
    });
    let server = futures::executor::block_on(Standin::start(handler));
    Rig {
        server,
        fake: Arc::new(Fake {
            routes: Mutex::new(HashMap::new()),
            over: None,
            verifies: AtomicUsize::new(0),
        }),
    }
}

#[tokio::test]
async fn idempotency_in_progress_is_asked_again_then_unavailable() {
    let rig = rig(&[(("GET", "/v1/me"), vec![
        (409, r#"{"error":{"code":"idempotency_in_progress","message":""}}"#.into()),
        (409, r#"{"error":{"code":"idempotency_in_progress","message":""}}"#.into()),
        (409, r#"{"error":{"code":"idempotency_in_progress","message":""}}"#.into()),
    ])]);
    let service = service(&rig);
    let result = service.inner.notices_ready().await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "status 409"
    ));
    assert_eq!(count(&rig, "GET", "/v1/me"), 3);
}

#[tokio::test]
async fn no_answer_in_time_is_said_so() {
    let handler: crate::broker_http::standin::Handler = Arc::new(|_: &Recorded| Reaction::Hang);
    let server = futures::executor::block_on(Standin::start(handler));
    let rig = Rig {
        server,
        fake: Arc::new(Fake {
            routes: Mutex::new(HashMap::new()),
            over: None,
            verifies: AtomicUsize::new(0),
        }),
    };
    let service = service(&rig);
    let result = service.inner.notices_ready().await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "no answer in time"
    ));
}

#[tokio::test]
async fn a_broken_answer_is_said_so() {
    let handler: crate::broker_http::standin::Handler = Arc::new(|_: &Recorded| Reaction::Cut);
    let server = futures::executor::block_on(Standin::start(handler));
    let rig = Rig {
        server,
        fake: Arc::new(Fake {
            routes: Mutex::new(HashMap::new()),
            over: None,
            verifies: AtomicUsize::new(0),
        }),
    };
    let service = service(&rig);
    let result = service.inner.notices_ready().await;
    let why = match result {
        Err(AccountError::Unavailable { why, .. }) => why,
        other => panic!("expected unavailable, got {other:?}"),
    };
    assert!(why == "the answer broke off" || why == "the answer cannot be read");
}

#[tokio::test]
async fn an_unreachable_service_is_said_so() {
    let rig = rig(&[]);
    let url = "http://127.0.0.1:9";
    let service = HttpAccountService::new(&settings(url), 16602, OWNER_KEY, NOTICES_KEY)
        .unwrap()
        .with_limits(quick_limits())
        .unwrap();
    let _ = &rig;
    let result = service.inner.notices_ready().await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "cannot be reached"
    ));
}

#[test]
fn a_path_id_is_checked_before_any_call() {
    for good in [
        "01a2aca3-507e-7766-93af-0bffe322d384",
        "00000000-0000-0000-0000-000000000000",
    ] {
        assert!(calls::id_is_uuid(good), "{good}");
    }
    for bad in [
        "../x".to_string(),
        "a/b".to_string(),
        String::new(),
        "01a2aca3-507e-7766-93af-0bffe322d38".to_string(),
        "x".repeat(37),
        "g1a2aca3-507e-7766-93af-0bffe322d384".to_string(),
        "01a2aca3:507e-7766-93af-0bffe322d384".to_string(),
    ] {
        assert!(!calls::id_is_uuid(&bad), "{bad}");
    }
}

#[tokio::test]
async fn no_error_text_carries_the_host_the_session_or_a_key() {
    let mut texts = Vec::new();
    let rig = rig(&[(("GET", "/v1/me"), vec![
        (500, String::new()),
        (429, String::new()),
        (404, "not json".into()),
    ])]);
    let no_text_service = service(&rig);
    for _ in 0..3 {
        texts.push(err_text(no_text_service.inner.notices_ready().await));
    }
    let handler: crate::broker_http::standin::Handler = Arc::new(|_: &Recorded| Reaction::Hang);
    let server = futures::executor::block_on(Standin::start(handler));
    let hanging = Rig {
        server,
        fake: Arc::new(Fake {
            routes: Mutex::new(HashMap::new()),
            over: None,
            verifies: AtomicUsize::new(0),
        }),
    };
    let hanging_service = service(&hanging);
    texts.push(err_text(hanging_service.inner.notices_ready().await));
    let unreachable_service = HttpAccountService::new(
        &settings("http://127.0.0.1:9"),
        16602,
        OWNER_KEY,
        NOTICES_KEY,
    )
    .unwrap()
    .with_limits(quick_limits())
    .unwrap();
    texts.push(err_text(unreachable_service.inner.notices_ready().await));
    for text in &texts {
        assert!(!text.contains("127.0.0.1"), "{text}");
        assert!(!text.contains("session-"), "{text}");
        assert!(!text.contains("storage.test"), "{text}");
        assert!(!text.contains("1111"), "{text}");
    }
}

#[tokio::test]
async fn from_config_is_none_without_the_settings() {
    let vars = [
        ("ATTESTOR_CHAIN_ID", "16602"),
        ("ATTESTOR_CHAIN_RPC", "https://rpc.test"),
        ("ATTESTOR_AGENTIC_ID_ADDR", "0x0000000000000000000000000000000000000001"),
        ("ATTESTOR_TAPP_REGISTRY_ADDR", "0x0000000000000000000000000000000000000002"),
        ("ATTESTOR_STORAGE_INDEXER", "https://indexer.test"),
        ("ATTESTOR_DB_URL", "postgres://test"),
        ("ATTESTOR_SANDBOX_PROXY_ADDR", "127.0.0.1:1"),
    ];
    for (key, value) in vars {
        std::env::set_var(key, value);
    }
    for key in [
        "ATTESTOR_ACCOUNT_URL",
        "ATTESTOR_ACCOUNT_SIGNIN_DOMAIN",
        "ATTESTOR_STORAGE_V2_RELAYER",
        "ATTESTOR_STORAGE_V2_PAYOUTS",
    ] {
        std::env::remove_var(key);
    }
    let kms = crate::kms::MockKmsClient::from_bytes([9u8; 32]);
    let cfg = Config::from_env().unwrap();
    assert!(cfg.storage_accounts.is_none());
    assert!(from_config(&cfg, &kms).await.unwrap().is_none());
    std::env::set_var("ATTESTOR_ACCOUNT_URL", "https://account.test");
    std::env::set_var("ATTESTOR_ACCOUNT_SIGNIN_DOMAIN", "account.test");
    std::env::set_var("ATTESTOR_STORAGE_V2_RELAYER", "https://storage.test");
    std::env::set_var("ATTESTOR_STORAGE_V2_PAYOUTS", "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b");
    let cfg = Config::from_env().unwrap();
    let service = from_config(&cfg, &kms).await.unwrap();
    assert!(service.is_some());
    for (key, _) in vars {
        std::env::remove_var(key);
    }
    for key in [
        "ATTESTOR_ACCOUNT_URL",
        "ATTESTOR_ACCOUNT_SIGNIN_DOMAIN",
        "ATTESTOR_STORAGE_V2_RELAYER",
        "ATTESTOR_STORAGE_V2_PAYOUTS",
    ] {
        std::env::remove_var(key);
    }
}
