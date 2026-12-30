use super::session::unix_now;
use super::*;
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
        connect: Duration::from_secs(1),
        call: Duration::from_millis(1500),
        step: Duration::from_secs(3),
        body: 4 * 1024 * 1024,
        list: 32 * 1024 * 1024,
        idempotency_pause: Duration::from_millis(5),
        idempotency_tries: 2,
        signin_wait: Duration::from_secs(60),
        session_fresh: 3600,
        session_error_pause: Duration::from_millis(50),
        touched_every: Duration::from_millis(20),
    }
}

type Override = Box<dyn Fn(&Recorded) -> Option<Reaction> + Send + Sync>;

fn pattern_matches(pattern: &str, key: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = key;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            if part.is_empty() || rest.starts_with(part) {
                rest = &rest[part.len()..];
            } else {
                return false;
            }
        } else if i + 1 == parts.len() {
            if !rest.ends_with(part) {
                return false;
            }
        } else if part.is_empty() {
            continue;
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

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
            if let Some(reaction) = over(&recorded) {
                if let Reaction::Answer { status, body } = reaction {
                    return (status, String::from_utf8_lossy(&body).to_string());
                }
            }
        }
        let key = format!("{method} {}", path.split('?').next().unwrap_or(path));
        let matched = {
            let routes = self.routes.lock().unwrap();
            if routes.get(&key).is_some_and(|q| !q.is_empty()) {
                Some(key)
            } else {
                routes
                    .keys()
                    .filter(|k| k.contains('*') && pattern_matches(k, &key))
                    .max_by_key(|k| k.chars().filter(|c| *c != '*').count())
                    .cloned()
            }
        };
        if let Some(matched) = matched {
            let mut routes = self.routes.lock().unwrap();
            let queue = routes.get_mut(&matched).unwrap();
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
    #[allow(dead_code)]
    fake: Arc<Fake>,
}

fn rig_with(fake: Arc<Fake>) -> Rig {
    let handler_fake = fake.clone();
    let handler: crate::broker_http::standin::Handler = Arc::new(move |recorded: &Recorded| {
        if let Some(over) = &handler_fake.over {
            if let Some(reaction) = over(recorded) {
                return reaction;
            }
        }
        let (status, body) = handler_fake.answer(&recorded.method, &recorded.path, &recorded.body);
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
    let rig = rig(&[(
        ("GET", "/v1/me"),
        vec![
            (
                401,
                r#"{"error":{"code":"invalid_credential","message":"expired"}}"#.into(),
            ),
            (200, r#"{"email_bound":true}"#.into()),
        ],
    )]);
    let service = service(&rig);
    service.inner.users[1].sessions.put(session::Session {
        token: "session-dead".into(),
        expires_at: unix_now() + 7 * 86400,
    });
    assert_eq!(service.inner.notices_ready().await, Ok(true));
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
    assert_eq!(count(&rig, "GET", "/v1/me"), 2);
}

struct Capture(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Capture {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() == tracing::Level::ERROR
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Fields(Vec<String>);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push(format!("{}={:?}", field.name(), value));
            }
        }
        let mut fields = Fields(Vec::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(format!(
            "{:?} {}",
            event.metadata().level(),
            fields.0.join(" ")
        ));
    }
}

#[tokio::test]
async fn a_session_refused_twice_is_one_line_a_minute_for_each_user() {
    let said = Arc::new(Mutex::new(Vec::new()));
    let _other = tracing::Dispatch::new(Capture(Arc::new(Mutex::new(Vec::new()))));
    let _guard = tracing::subscriber::set_default(Capture(said.clone()));
    let refused_rig = rig(&[(
        ("POST", "/v1/auth/wallet/verify"),
        vec![(401, DEAD_SESSION.into())],
    )]);
    let no_answer_rig = rig(&[(
        ("POST", "/v1/auth/wallet/verify"),
        vec![(500, String::new())],
    )]);
    let rig = rig(&[(("GET", "/v1/me"), vec![(401, DEAD_SESSION.into())])]);
    let service = service(&rig);
    assert!(matches!(
        service.inner.notices_ready().await,
        Err(AccountError::Unavailable { .. })
    ));
    assert!(matches!(
        service.inner.notices_ready().await,
        Err(AccountError::Unavailable { .. })
    ));
    let lines = said.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "two flows, one line: {lines:?}");
    assert!(lines[0].contains("Level(Error)"), "{lines:?}");
    assert!(lines[0].contains(r#"user="notices""#), "{lines:?}");
    assert!(
        lines[0].contains(r#"operation="notices_ready""#),
        "{lines:?}"
    );
    service
        .inner
        .note_refused_session(AccountUser::Owner, "take_card");
    let lines = said.lock().unwrap().clone();
    assert_eq!(lines.len(), 2, "the other user has its own line: {lines:?}");
    assert!(lines[1].contains(r#"user="owner""#), "{lines:?}");
    assert!(lines[1].contains(r#"operation="take_card""#), "{lines:?}");
    service
        .inner
        .note_refused_session(AccountUser::Owner, "take_card");
    service
        .inner
        .note_refused_session(AccountUser::Notices, "open");
    let lines = said.lock().unwrap().clone();
    assert_eq!(lines.len(), 2, "nothing more within the pause: {lines:?}");
    tokio::time::sleep(Duration::from_millis(60)).await;
    service
        .inner
        .note_refused_session(AccountUser::Notices, "open");
    let lines = said.lock().unwrap().clone();
    assert_eq!(lines.len(), 3, "a line again after the pause: {lines:?}");
    assert!(lines[2].contains(r#"user="notices""#), "{lines:?}");

    let refused_service = HttpAccountService::new(
        &settings(&refused_rig.server.url),
        16602,
        OWNER_KEY,
        NOTICES_KEY,
    )
    .unwrap()
    .with_limits(quick_limits())
    .unwrap();
    assert!(matches!(
        refused_service.inner.notices_ready().await,
        Err(AccountError::Unavailable { .. })
    ));
    let lines = said.lock().unwrap().clone();
    assert_eq!(
        lines.len(),
        4,
        "a refused sign-in writes the line: {lines:?}"
    );
    assert!(
        lines[3].contains(r#"operation="notices_ready""#),
        "{lines:?}"
    );
    assert!(lines[3].contains(r#"user="notices""#), "{lines:?}");
    assert!(lines[3].contains("sign-in is refused"), "{lines:?}");

    let no_answer_service = HttpAccountService::new(
        &settings(&no_answer_rig.server.url),
        16602,
        OWNER_KEY,
        NOTICES_KEY,
    )
    .unwrap()
    .with_limits(quick_limits())
    .unwrap();
    assert!(matches!(
        no_answer_service.inner.notices_ready().await,
        Err(AccountError::Unavailable { .. })
    ));
    let lines = said.lock().unwrap().clone();
    assert_eq!(
        lines.len(),
        4,
        "a sign-in without an answer writes no line: {lines:?}"
    );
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
                return Some(Reaction::Answer {
                    status: 500,
                    body: br#"{"error":{"code":"boom","message":"down"}}"#.to_vec(),
                });
            }
            None
        })),
        verifies: AtomicUsize::new(0),
    }));
    let service = service(&rig);
    let first = service
        .inner
        .session_of(AccountUser::Notices, "notices_ready")
        .await;
    assert!(matches!(first, Err(AccountError::Unavailable { .. })));
    let calls_before = rig.server.requests.lock().unwrap().len();
    let second = service
        .inner
        .session_of(AccountUser::Notices, "notices_ready")
        .await;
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
    let notices = service
        .inner
        .session_of(AccountUser::Notices, "notices_ready")
        .await;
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
    let address: alloy::primitives::Address = "0xaeA572316038d5C63A8F450b1FB284c870340F05"
        .parse()
        .unwrap();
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
    let prefixed = format!(
        "\x19Ethereum Signed Message:\n{}{}",
        recorded.len(),
        recorded
    );
    let digest = keccak256(prefixed.as_bytes()).0;
    let recovered = crate::crypto::recover_prehash_signer(&digest, &bytes).unwrap();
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
    fn shaped(code: &str) -> String {
        serde_json::json!({"error": {"code": code, "message": ""}}).to_string()
    }
    let rows: Vec<(&str, Vec<(u16, String)>, Box<dyn Fn(&AccountError) -> bool>)> = vec![
        (
            "key_taken",
            vec![(409, r#"{"error":{"code":"key_taken","message":""}}"#.into())],
            Box::new(|e| matches!(e, AccountError::KeyTaken)),
        ),
        (
            "already_sponsored",
            vec![(
                409,
                r#"{"error":{"code":"already_sponsored","message":""}}"#.into(),
            )],
            Box::new(|e| matches!(e, AccountError::OtherCard)),
        ),
        (
            "429",
            vec![(429, String::new())],
            Box::new(unavailable_with("status 429")),
        ),
        (
            "500",
            vec![(500, String::new())],
            Box::new(unavailable_with("status 500")),
        ),
        (
            "another 2xx",
            vec![(201, String::new())],
            Box::new(unavailable_with("status 201")),
        ),
        (
            "another 2xx in the shape of a refusal",
            vec![(201, shaped("not_found"))],
            Box::new(unavailable_with("status 201")),
        ),
        (
            "a redirect in the shape of a refusal",
            vec![(302, shaped("not_found"))],
            Box::new(unavailable_with("status 302")),
        ),
        (
            "429 in the shape of a refusal",
            vec![(429, shaped("rate_limited"))],
            Box::new(unavailable_with("status 429")),
        ),
        (
            "503 in the shape of a refusal",
            vec![(503, shaped("unavailable"))],
            Box::new(unavailable_with("status 503")),
        ),
        (
            "not json",
            vec![(200, "not json".into())],
            Box::new(unavailable_with("the answer cannot be read")),
        ),
        (
            "4xx with code",
            vec![(
                400,
                r#"{"error":{"code":"invalid_json","message":""}}"#.into(),
            )],
            Box::new(refused_with("invalid_json")),
        ),
        (
            "4xx without the shape",
            vec![(404, String::new())],
            Box::new(unavailable_with("status 404")),
        ),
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
    let handler: crate::broker_http::standin::Handler =
        Arc::new(|_: &Recorded| Reaction::Redirect {
            to: "https://elsewhere.test/v1/me".into(),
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
    let rig = rig(&[(
        ("GET", "/v1/me"),
        vec![
            (
                409,
                r#"{"error":{"code":"idempotency_in_progress","message":""}}"#.into(),
            ),
            (
                409,
                r#"{"error":{"code":"idempotency_in_progress","message":""}}"#.into(),
            ),
            (
                409,
                r#"{"error":{"code":"idempotency_in_progress","message":""}}"#.into(),
            ),
        ],
    )]);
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
    let rig = rig(&[(
        ("GET", "/v1/me"),
        vec![
            (500, String::new()),
            (429, String::new()),
            (404, "not json".into()),
        ],
    )]);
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

const AGENT: SealId = SealId::repeat_byte(0xab);
const ORG_ID: &str = "01a2aca3-507e-7766-93af-0bffe322d384";
const INVITE_ID: &str = "01a2aca3-5089-7497-850b-21ad2c5084c7";
const PRINCIPAL: &str = "01a2aca3-5080-74da-a29a-2ba0b33a42c2";

fn org_answer(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","kind":"org","name":"x","status":"active","role":"owner","principal_id":"{PRINCIPAL}"}}"#
    )
}

fn invitations_answer(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","account_id":"{ORG_ID}","role":"billing","invitee_kind":"wallet","invitee":"0xd38f60e374ac9d3703fdf0b404dbb11716f01c1a","status":"pending","created_at":0,"expires_at":0}}"#
    )
}

fn happy_open_routes() -> Vec<((&'static str, &'static str), Vec<(u16, String)>)> {
    vec![
        (("POST", "/v1/orgs"), vec![(201, org_answer(ORG_ID))]),
        (
            ("POST", "/v1/accounts/*"),
            vec![(201, invitations_answer(INVITE_ID))],
        ),
        (
            ("POST", "/v1/me/invitations/*"),
            vec![(200, org_answer(ORG_ID))],
        ),
    ]
}

fn count_prefix(rig: &Rig, method: &str, path_prefix: &str) -> usize {
    rig.server
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == method && r.path.starts_with(path_prefix))
        .count()
}

#[tokio::test]
async fn open_makes_the_account_in_the_recorded_order() {
    let rig = rig(&happy_open_routes());
    let service = service(&rig);
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, ORG_ID);
    let notices_line = session::address_of(&NOTICES_KEY).to_checksum(None);
    let requests = rig.server.requests.lock().unwrap();
    let mut seen = Vec::new();
    for r in requests.iter() {
        seen.push(format!("{} {}", r.method, r.path));
    }
    assert_eq!(
        seen,
        vec![
            "POST /v1/auth/wallet/nonce",
            "POST /v1/auth/wallet/verify",
            "GET /v1/accounts",
            "POST /v1/auth/wallet/nonce",
            "POST /v1/auth/wallet/verify",
            "GET /v1/me",
            "POST /v1/orgs",
            "POST /v1/accounts/01a2aca3-507e-7766-93af-0bffe322d384/invitations",
            "POST /v1/me/invitations/01a2aca3-5089-7497-850b-21ad2c5084c7/accept",
        ]
    );
    let org = requests.iter().find(|r| r.path == "/v1/orgs").unwrap();
    let body: serde_json::Value = serde_json::from_slice(&org.body).unwrap();
    assert_eq!(
        body["name"],
        crate::account_service::storage_account_name(AGENT)
    );
    assert_eq!(
        org.headers["idempotency-key"],
        format!("agentdna-org-{AGENT:#x}")
    );
    let invite = requests
        .iter()
        .find(|r| r.path.starts_with("/v1/accounts/"))
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&invite.body).unwrap();
    assert_eq!(body["invitee"], notices_line.to_lowercase());
    assert_eq!(body["invitee_kind"], "wallet");
    assert_eq!(body["role"], "billing");
    assert_eq!(
        invite.headers["idempotency-key"],
        format!("agentdna-inv-{AGENT:#x}-{ORG_ID}")
    );
}

#[tokio::test]
async fn open_takes_the_account_it_finds_and_invites_again() {
    let name = crate::account_service::storage_account_name(AGENT);
    let list = format!(
        r#"{{"accounts":[{{"id":"01a2aca3-50b1-7315-952e-6da267aba852","kind":"org","name":"other","status":"active","role":"owner","principal_id":"{PRINCIPAL}"}},{{"id":"01a2aca3-50b1-7315-952e-6da267aba851","kind":"org","name":"{name}","status":"active","role":"owner","principal_id":"{PRINCIPAL}"}},{{"id":"01a2aca3-50b1-7315-952e-6da267aba850","kind":"org","name":"{name}","status":"active","role":"owner","principal_id":"{PRINCIPAL}"}}]}}"#
    );
    let mut routes = happy_open_routes();
    routes.push((("GET", "/v1/accounts"), vec![(200, list)]));
    let rig = rig(&routes);
    let service = service(&rig);
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, "01a2aca3-50b1-7315-952e-6da267aba850");
    assert_eq!(count(&rig, "POST", "/v1/orgs"), 0);
    assert_eq!(count(&rig, "GET", "/v1/me"), 0);
    assert_eq!(
        count_prefix(
            &rig,
            "POST",
            "/v1/accounts/01a2aca3-50b1-7315-952e-6da267aba850/invitations"
        ),
        1
    );
}

#[tokio::test]
async fn an_already_member_notices_needs_no_acceptance() {
    let mut routes = happy_open_routes();
    routes.push((
        ("POST", "/v1/accounts/*"),
        vec![(
            409,
            r#"{"error":{"code":"already_member","message":"already a member"}}"#.into(),
        )],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    service
        .inner
        .notices_bound
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, ORG_ID);
    assert_eq!(count(&rig, "POST", "/v1/orgs"), 1);
    assert_eq!(count_prefix(&rig, "POST", "/v1/me/invitations/"), 0);
}

#[tokio::test]
async fn a_closed_acceptance_counts_as_done() {
    let mut routes = happy_open_routes();
    routes.push((
        ("POST", "/v1/me/invitations/*"),
        vec![(
            409,
            r#"{"error":{"code":"invitation_closed","message":"no longer open"}}"#.into(),
        )],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    service
        .inner
        .notices_bound
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, ORG_ID);
}

#[tokio::test]
async fn without_an_e_mail_nothing_is_created() {
    let rig = rig(&[(
        ("GET", "/v1/me"),
        vec![(200, r#"{"email_bound":false}"#.into())],
    )]);
    let service = service(&rig);
    match service.inner.open(AGENT).await {
        Err(AccountError::Refused { op, code }) => {
            assert_eq!((op, code.as_str()), ("open", "storage_not_ready"));
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(count(&rig, "POST", "/v1/orgs"), 0);
    assert_eq!(count_prefix(&rig, "POST", "/v1/accounts/"), 0);
}

#[tokio::test]
async fn an_error_once_does_not_make_a_second_organisation() {
    let mut routes = happy_open_routes();
    routes.push((
        ("POST", "/v1/orgs"),
        vec![(500, String::new()), (201, org_answer(ORG_ID))],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    assert!(service.inner.open(AGENT).await.is_err());
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, ORG_ID);
    assert_eq!(count(&rig, "POST", "/v1/orgs"), 2);
    assert_eq!(count_prefix(&rig, "POST", "/v1/accounts/"), 1);
}

#[tokio::test]
async fn a_failed_step_after_the_organisation_ends_with_the_same_one() {
    let name = crate::account_service::storage_account_name(AGENT);
    let closed = format!(
        r#"{{"accounts":[{{"id":"{ORG_ID}","kind":"org","name":"{name}","status":"active","role":"owner","principal_id":"{PRINCIPAL}"}}]}}"#
    );
    let mut routes = happy_open_routes();
    routes.push((
        ("POST", "/v1/accounts/*"),
        vec![(500, String::new()), (201, invitations_answer(INVITE_ID))],
    ));
    routes.push((("GET", "/v1/accounts"), vec![(200, closed.clone())]));
    let rig = rig(&routes);
    let service = service(&rig);
    assert!(service.inner.open(AGENT).await.is_err());
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, ORG_ID);
    assert_eq!(count(&rig, "POST", "/v1/orgs"), 0);
    assert_eq!(count_prefix(&rig, "POST", "/v1/accounts/"), 2);
    assert_eq!(count_prefix(&rig, "POST", "/v1/me/invitations/"), 1);
}

#[tokio::test]
async fn a_closed_or_foreign_organisation_of_the_same_name_is_not_taken() {
    let name = crate::account_service::storage_account_name(AGENT);
    let list = format!(
        r#"{{"accounts":[{{"id":"01a2aca3-50b1-7315-952e-6da267aba859","kind":"org","name":"{name}","status":"closed","role":"owner","principal_id":"{PRINCIPAL}"}},{{"id":"01a2aca3-50b1-7315-952e-6da267aba858","kind":"org","name":"{name}","status":"active","role":"billing","principal_id":"{PRINCIPAL}"}}]}}"#
    );
    let mut routes = happy_open_routes();
    routes.push((("GET", "/v1/accounts"), vec![(200, list)]));
    let rig = rig(&routes);
    let service = service(&rig);
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, ORG_ID);
}

#[tokio::test]
async fn a_bound_e_mail_is_remembered_for_the_life_of_the_process() {
    let mut routes = happy_open_routes();
    routes.push((
        ("GET", "/v1/me"),
        vec![(200, r#"{"email_bound":true}"#.into())],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    service.inner.open(AGENT).await.unwrap();
    service.inner.open(SealId::repeat_byte(0xcd)).await.unwrap();
    assert_eq!(count(&rig, "GET", "/v1/me"), 1);
}

#[tokio::test]
async fn a_big_answer_is_read_within_the_limit() {
    let pad = "a".repeat(5 * 1024 * 1024);
    let me = format!(r#"{{"pad":"{pad}"}}"#);
    let list = format!(r#"{{"accounts":[{{"pad":"{pad}"}}]}}"#);
    let rig = rig(&[
        (("GET", "/v1/me"), vec![(200, me)]),
        (("GET", "/v1/accounts"), vec![(200, list)]),
    ]);
    let service = service(&rig);
    let result = service.inner.notices_ready().await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));
    let result = service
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
    assert!(result.is_ok());
}

const SERVICE_ID: &str = "01a2aca3-50e3-7864-981e-640e4dded01f";
const KEY_ID: &str = "01a2aca3-50f6-77c8-8649-656c56ed561d";
const KEY_ADDRESS: &str = "0x85710013e979e630e9218ef7ae1aee0ae088be57";

fn services_answer(names: &[&str]) -> String {
    let entries: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            format!(
                r#"{{"id":"01a2aca3-50e3-7864-981e-640e4dded0{}","name":"{name}","created_at":0}}"#,
                i + 10
            )
        })
        .collect();
    format!(r#"{{"services":[{}]}}"#, entries.join(","))
}

fn registered_key() -> crate::account_service::NewKey {
    crate::account_service::NewKey {
        account_id: ORG_ID.into(),
        holder: AGENT,
        role: crate::account_service::KeyRole::Own,
        private_key: [0x42; 32],
    }
}

fn guest_key() -> crate::account_service::NewKey {
    crate::account_service::NewKey {
        account_id: ORG_ID.into(),
        holder: AGENT,
        role: crate::account_service::KeyRole::Guest {
            expires_at: 1800784714,
            month_micros: 50000,
        },
        private_key: [0x42; 32],
    }
}

fn key_answer(address: &str, principal: &str, expires_at: i64) -> String {
    format!(
        r#"{{"id":"{KEY_ID}","type":"signed","address":"{address}","account_id":"{ORG_ID}","principal_id":"{principal}","kind":"key","purpose":"product","name":"n","products":["storage"],"scopes":[],"created_at":0,"expires_at":{expires_at},"last_used_at":0}}"#
    )
}

fn add_key_routes() -> Vec<((&'static str, &'static str), Vec<(u16, String)>)> {
    vec![
        (
            ("GET", "/v1/accounts/*/services"),
            vec![(200, services_answer(&[]))],
        ),
        (
            ("POST", "/v1/accounts/*/services"),
            vec![(
                201,
                format!(r#"{{"id":"{SERVICE_ID}","name":"n","created_at":0}}"#),
            )],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/publish"),
            vec![(204, String::new())],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/delete"),
            vec![(204, String::new())],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/upload"),
            vec![(204, String::new())],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/read"),
            vec![(204, String::new())],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/hot"),
            vec![(204, String::new())],
        ),
        (
            ("PUT", "/v1/principals/*/budgets/*"),
            vec![(204, String::new())],
        ),
        (
            ("POST", "/v1/keys/nonce"),
            vec![(
                200,
                r#"{"nonce":"96b7b15c3db13ec3ecc17a02a2c922d9"}"#.into(),
            )],
        ),
        (
            ("POST", "/v1/accounts/*/keys"),
            vec![(
                201,
                key_answer(
                    &format!("{:#x}", session::address_of(&[0x42; 32])),
                    SERVICE_ID,
                    0,
                ),
            )],
        ),
        (
            ("GET", "/v1/accounts/*/keys"),
            vec![(200, format!(r#"{{"keys":[]}}"#))],
        ),
    ]
}

fn paths_of(rig: &Rig, method: &str) -> Vec<String> {
    rig.server
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == method)
        .map(|r| r.path.clone())
        .filter(|p| !p.starts_with("/v1/auth"))
        .collect()
}

#[tokio::test]
async fn add_key_registers_an_own_key_in_the_order() {
    let rig = rig(&add_key_routes());
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.key_id, KEY_ID);
    assert_eq!(added.principal_id, SERVICE_ID);
    assert_eq!(added.address, session::address_of(&[0x42; 32]));
    assert_eq!(added.expires_at, None);
    assert_eq!(
        paths_of(&rig, "PUT"),
        vec![
            "/v1/principals/01a2aca3-50e3-7864-981e-640e4dded01f/limits/storage/publish"
                .to_string(),
            "/v1/principals/01a2aca3-50e3-7864-981e-640e4dded01f/limits/storage/delete".to_string(),
        ]
    );
    let before_key = |rig: &Rig, what: &str| {
        let requests = rig.server.requests.lock().unwrap();
        let key_at = requests
            .iter()
            .position(|r| r.path.ends_with("/keys") && r.method == "POST")
            .unwrap_or(usize::MAX);
        requests
            .iter()
            .position(|r| r.method == what)
            .is_some_and(|at| at < key_at)
    };
    assert!(before_key(&rig, "PUT"));
    assert_eq!(
        paths_of(&rig, "POST"),
        vec![
            format!("/v1/accounts/{ORG_ID}/services"),
            "/v1/keys/nonce".to_string(),
            format!("/v1/accounts/{ORG_ID}/keys"),
        ]
    );
    let requests = rig.server.requests.lock().unwrap();
    let create = requests
        .iter()
        .find(|r| r.path.ends_with("/services") && r.method == "POST")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(body["name"], format!("agent {AGENT:#x}"));
    assert_eq!(
        create.headers["idempotency-key"],
        format!("agentdna-svc-{ORG_ID}-{AGENT:#x}")
    );
    let register = requests
        .iter()
        .find(|r| r.path.ends_with("/keys") && r.method == "POST")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&register.body).unwrap();
    assert_eq!(
        body["address"],
        format!("{:#x}", session::address_of(&[0x42; 32]))
    );
    assert_eq!(body["name"], format!("agent {AGENT:#x}"));
    assert_eq!(body["nonce"], "96b7b15c3db13ec3ecc17a02a2c922d9");
    assert_eq!(body["principal_id"], SERVICE_ID);
    assert_eq!(body["products"], serde_json::json!(["storage"]));
    assert_eq!(body["type"], "signed");
    assert!(body.get("expires_at").is_none());
    let keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    assert_eq!(
        keys,
        vec![
            "address",
            "name",
            "nonce",
            "principal_id",
            "products",
            "signature",
            "type"
        ]
    );
}

#[tokio::test]
async fn add_key_registers_a_guest_key_with_upload_off_and_a_budget() {
    let mut routes = add_key_routes();
    routes.push((
        ("POST", "/v1/accounts/*/keys"),
        vec![(
            201,
            key_answer(
                &format!("{:#x}", session::address_of(&[0x42; 32])),
                SERVICE_ID,
                1800784714,
            ),
        )],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&guest_key()).await.unwrap();
    assert_eq!(added.expires_at, Some(1800784714));
    let mut guest_puts = paths_of(&rig, "PUT");
    guest_puts.sort();
    let mut wanted = vec![
        "/v1/principals/01a2aca3-50e3-7864-981e-640e4dded01f/limits/storage/publish".to_string(),
        "/v1/principals/01a2aca3-50e3-7864-981e-640e4dded01f/limits/storage/delete".to_string(),
        "/v1/principals/01a2aca3-50e3-7864-981e-640e4dded01f/limits/storage/upload".to_string(),
        "/v1/principals/01a2aca3-50e3-7864-981e-640e4dded01f/budgets/month?product=storage"
            .to_string(),
    ];
    wanted.sort();
    assert_eq!(guest_puts, wanted);
    let requests = rig.server.requests.lock().unwrap();
    let budget = requests
        .iter()
        .find(|r| r.path.starts_with("/v1/principals/") && r.path.contains("budgets"))
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&budget.body).unwrap();
    assert_eq!(body["amount_micros"], 50000);
    let register = requests
        .iter()
        .find(|r| r.path.ends_with("/keys") && r.method == "POST")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&register.body).unwrap();
    assert_eq!(body["expires_at"], 1800784714);
}

#[tokio::test]
async fn the_clean_ups_key_may_delete_and_nothing_else() {
    let mut routes = add_key_routes();
    routes.push((
        ("GET", "/v1/accounts/*/services"),
        vec![(200, services_answer(&[&format!("agent {AGENT:#x}")]))],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let cleaner = crate::account_service::NewKey {
        role: crate::account_service::KeyRole::Cleaner,
        ..registered_key()
    };
    let added = service.inner.add_key(&cleaner).await.unwrap();
    assert_eq!(added.principal_id, SERVICE_ID, "not the agent's own");
    assert_eq!(added.expires_at, None);
    let mut puts = paths_of(&rig, "PUT");
    puts.sort();
    assert_eq!(
        puts,
        ["hot", "publish", "read", "upload"].map(|what| format!(
            "/v1/principals/01a2aca3-50e3-7864-981e-640e4dded01f/limits/storage/{what}"
        ))
    );
    assert_eq!(deletes(&rig), Vec::<String>::new());
    let requests = rig.server.requests.lock().unwrap();
    let body_of = |method: &str, tail: &str| {
        let sent = requests
            .iter()
            .find(|r| r.method == method && r.path.ends_with(tail))
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&sent.body).unwrap()
    };
    for what in ["hot", "publish", "read", "upload"] {
        assert_eq!(
            body_of("PUT", &format!("/{what}")),
            serde_json::json!({"value": 0})
        );
    }
    assert_eq!(body_of("POST", "/services")["name"], "clean-up");
    let create = requests
        .iter()
        .find(|r| r.path.ends_with("/services") && r.method == "POST")
        .unwrap();
    assert_eq!(
        create.headers["idempotency-key"],
        format!("agentdna-svc-{ORG_ID}-clean-up")
    );
    let register = body_of("POST", "/keys");
    assert_eq!(register["name"], "clean-up");
    assert_eq!(register["principal_id"], SERVICE_ID);
    assert!(register.get("expires_at").is_none());
}

#[tokio::test]
async fn a_failing_limit_registers_no_key() {
    let mut routes = add_key_routes();
    routes.push((
        ("PUT", "/v1/principals/*/limits/storage/delete"),
        vec![(500, String::new())],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    assert!(service.inner.add_key(&registered_key()).await.is_err());
    assert_eq!(count(&rig, "POST", "/v1/keys/nonce"), 0);
    assert_eq!(
        count(&rig, "POST", &format!("/v1/accounts/{ORG_ID}/keys")),
        0
    );
}

#[tokio::test]
async fn an_existing_principal_is_used_again() {
    let mut routes = add_key_routes();
    routes.push((
        ("GET", "/v1/accounts/*/services"),
        vec![(200, services_answer(&[&format!("agent {AGENT:#x}")]))],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.principal_id, "01a2aca3-50e3-7864-981e-640e4dded010");
    assert_eq!(count_prefix(&rig, "POST", "/v1/accounts/"), 1);
    assert_eq!(count(&rig, "POST", "/v1/keys/nonce"), 1);
}

#[test]
fn the_recorded_key_signature_belongs_to_the_recorded_address() {
    let recorded = calls::key_message(
        ORG_ID,
        "01a2aca3-50e3-7864-981e-640e4dded01f",
        "96b7b15c3db13ec3ecc17a02a2c922d9",
    );
    assert_eq!(
        recorded,
        "0G account key\naccount: 01a2aca3-507e-7766-93af-0bffe322d384\nprincipal: 01a2aca3-50e3-7864-981e-640e4dded01f\nnonce: 96b7b15c3db13ec3ecc17a02a2c922d9"
    );
    let recorded_signature = "2522b968b863e9429954a3129499303a44cbc943aca078ee32737d1fbf4d6c270d8feef4193f98d2e7ddf37141136b1909dae20b578a0915a9e82e22370425581c";
    let bytes: Vec<u8> = (0..recorded_signature.len() / 2)
        .map(|i| u8::from_str_radix(&recorded_signature[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let prefixed = format!(
        "\x19Ethereum Signed Message:\n{}{}",
        recorded.len(),
        recorded
    );
    let digest = keccak256(prefixed.as_bytes()).0;
    let recovered = crate::crypto::recover_prehash_signer(&digest, &bytes).unwrap();
    assert_eq!(
        recovered,
        KEY_ADDRESS.parse::<alloy::primitives::Address>().unwrap()
    );
}

#[tokio::test]
async fn a_taken_key_in_the_list_is_the_answer() {
    let mut routes = add_key_routes();
    routes.push((
        ("POST", "/v1/accounts/*/keys"),
        vec![(
            409,
            r#"{"error":{"code":"key_taken","message":"that key is registered already"}}"#.into(),
        )],
    ));
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(
            200,
            format!(
                r#"{{"keys":[{}]}}"#,
                key_answer(&session::address_of(&[0x42; 32]).to_string(), SERVICE_ID, 0)
            ),
        )],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.key_id, KEY_ID);
    assert_eq!(added.principal_id, SERVICE_ID);
    assert_eq!(added.expires_at, None);
    assert!(paths_of(&rig, "PUT").len() == 2);
}

#[tokio::test]
async fn a_taken_key_under_another_principal_or_absent_is_key_taken() {
    for list in [
        key_answer(
            &session::address_of(&[0x42; 32]).to_string(),
            "01a2aca3-5286-7c58-9d8c-65eb877c4df4",
            0,
        ),
        key_answer("0x1111111111111111111111111111111111111111", SERVICE_ID, 0),
    ] {
        let mut routes = add_key_routes();
        routes.push((
            ("POST", "/v1/accounts/*/keys"),
            vec![(
                409,
                r#"{"error":{"code":"key_taken","message":"taken"}}"#.into(),
            )],
        ));
        routes.push((
            ("GET", "/v1/accounts/*/keys"),
            vec![(200, format!(r#"{{"keys":[{list}]}}"#))],
        ));
        let rig = rig(&routes);
        let service = service(&rig);
        let result = service.inner.add_key(&registered_key()).await;
        assert!(matches!(result, Err(AccountError::KeyTaken)));
    }
    let mut routes = add_key_routes();
    routes.push((
        ("POST", "/v1/accounts/*/keys"),
        vec![(
            409,
            r#"{"error":{"code":"key_taken","message":"taken"}}"#.into(),
        )],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let result = service.inner.add_key(&registered_key()).await;
    assert!(matches!(result, Err(AccountError::KeyTaken)));
}

#[tokio::test]
async fn add_key_refuses_a_bad_account_id_without_a_call() {
    let rig = rig(&add_key_routes());
    let service = service(&rig);
    let mut key = registered_key();
    key.account_id = "../x".into();
    let result = service.inner.add_key(&key).await;
    assert!(matches!(
        result,
        Err(AccountError::Refused { code, .. }) if code == "not_found"
    ));
    assert_eq!(rig.server.requests.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn extend_key_patches_and_revoke_key_deletes() {
    let rig = rig(&[
        (
            ("PATCH", "/v1/keys/*"),
            vec![(200, r#"{"id":"x","expires_at":1}"#.into())],
        ),
        (("DELETE", "/v1/keys/*"), vec![(204, String::new())]),
    ]);
    let service = service(&rig);
    service.inner.extend_key(KEY_ID, 1803376714).await.unwrap();
    let requests = rig.server.requests.lock().unwrap();
    let patch = requests.iter().find(|r| r.method == "PATCH").unwrap();
    assert_eq!(patch.path, format!("/v1/keys/{KEY_ID}"));
    let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
    assert_eq!(body["expires_at"], 1803376714);
    drop(requests);
    service.inner.revoke_key(KEY_ID).await.unwrap();
    let requests = rig.server.requests.lock().unwrap();
    let delete = requests.iter().find(|r| r.method == "DELETE").unwrap();
    assert_eq!(delete.path, format!("/v1/keys/{KEY_ID}"));
}

#[tokio::test]
async fn a_revoked_key_may_be_revoked_again() {
    let rig = rig(&[(
        ("DELETE", "/v1/keys/*"),
        vec![(204, String::new()), (204, String::new())],
    )]);
    let service = service(&rig);
    service.inner.revoke_key(KEY_ID).await.unwrap();
    service.inner.revoke_key(KEY_ID).await.unwrap();
    assert_eq!(count(&rig, "DELETE", &format!("/v1/keys/{KEY_ID}")), 2);
}

#[tokio::test]
async fn a_bad_key_id_is_refused_without_a_call() {
    let rig = rig(&[]);
    let service = service(&rig);
    for bad in ["../x", "a/b", ""] {
        let result = service.inner.revoke_key(bad).await;
        assert!(
            matches!(result, Err(AccountError::Refused { code, .. }) if code == "not_found"),
            "{bad}"
        );
        let result = service.inner.extend_key(bad, 1).await;
        assert!(
            matches!(result, Err(AccountError::Refused { code, .. }) if code == "not_found"),
            "{bad}"
        );
    }
    assert_eq!(rig.server.requests.lock().unwrap().len(), 0);
}

const CARD_ID: &str = "01a2aca3-50b1-7315-952e-6da267aba852";
const OTHER_ACCOUNT: &str = "01a2aca3-50a5-7649-b79c-ba65d427dd3e";

fn sponsorship(
    id: &str,
    beneficiary: &str,
    products: &str,
    status: &str,
    ends_at: i64,
    expires_at: i64,
) -> String {
    format!(
        r#"{{"id":"{id}","sponsor_id":"{OTHER_ACCOUNT}","beneficiary_id":"{beneficiary}","products":{products},"cap_micros":1000000,"status":"{status}","cause":"","created_at":0,"accepted_at":0,"ends_at":{ends_at},"expires_at":{expires_at}}}"#
    )
}

fn cards_routes(list: String) -> Vec<((&'static str, &'static str), Vec<(u16, String)>)> {
    vec![
        (("GET", "/v1/accounts/*/sponsorships"), vec![(200, list)]),
        (
            ("POST", "/v1/sponsorships/*/accept"),
            vec![(
                200,
                format!(
                    r#"{{"sponsorship":{}}}"#,
                    sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "active", 0, 0)
                ),
            )],
        ),
        (
            ("POST", "/v1/sponsorships/*/leave"),
            vec![(
                200,
                format!(
                    r#"{{"sponsorship":{}}}"#,
                    sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "ended", 0, 0)
                ),
            )],
        ),
    ]
}

use crate::account_service::CardState;

#[tokio::test]
async fn an_account_may_have_had_very_many_cards() {
    let card = sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "active", 0, 0);
    let list = format!(r#"{{"sponsorships":[{}]}}"#, vec![card; 60].join(","));
    let rig = rig(&cards_routes(list.clone()));
    let set = settings(&rig.server.url);
    let service = HttpAccountService::new(&set, 16602, OWNER_KEY, NOTICES_KEY).unwrap();
    let limits = |list: usize| Limits {
        body: 4_096,
        list,
        ..quick_limits()
    };
    assert!(list.len() > 4_096);
    let service = service.with_limits(limits(list.len())).unwrap();
    assert_eq!(service.inner.cards(ORG_ID).await.unwrap().len(), 60);
    let service = service.with_limits(limits(list.len() - 1)).unwrap();
    let said = service.inner.cards(ORG_ID).await;
    assert!(matches!(said, Err(AccountError::Unavailable { .. })), "{said:?}");
}

#[tokio::test]
async fn the_recorded_list_of_cards_is_mapped() {
    let list = format!(
        r#"{{"sponsorships":[{},{},{},{},{},{}]}}"#,
        sponsorship(
            "01a2aca3-5213-7ca2-8544-76b84d859f9b",
            ORG_ID,
            r#"["storage"]"#,
            "handing_back",
            1800784714,
            0
        ),
        sponsorship(
            "01a2aca3-514c-73a1-a697-8bee62cf341f",
            ORG_ID,
            r#"["storage"]"#,
            "ended",
            0,
            0
        ),
        sponsorship(
            CARD_ID,
            ORG_ID,
            r#"["storage"]"#,
            "whatever_nobody_knows",
            0,
            0
        ),
        sponsorship(
            "01a2aca3-52e9-7582-8a7d-54a22c2c1d9e",
            ORG_ID,
            r#"["sandbox"]"#,
            "offered",
            0,
            1798797513
        ),
        sponsorship(
            "01a2aca3-52ea-7582-8a7d-54a22c2c1d9f",
            OTHER_ACCOUNT,
            r#"["storage"]"#,
            "offered",
            0,
            1798797513
        ),
        sponsorship(
            "01a2aca3-52eb-7582-8a7d-54a22c2c1d90",
            ORG_ID,
            r#"["storage"]"#,
            "offered",
            0,
            1798797513
        ),
    );
    let rig = rig(&cards_routes(list));
    let service = service(&rig);
    let cards = service.inner.cards(ORG_ID).await.unwrap();
    assert_eq!(cards.len(), 4);
    assert_eq!(cards[0].state, CardState::HandingBack);
    assert_eq!(cards[0].ends_at, Some(1800784714));
    assert_eq!(cards[1].state, CardState::Over);
    assert_eq!(cards[2].state, CardState::Over);
    assert_eq!(cards[3].state, CardState::Offered);
    assert_eq!(cards[3].expires_at, Some(1798797513));
    assert!(cards
        .iter()
        .all(|c| c.id != "01a2aca3-52e9-7582-8a7d-54a22c2c1d9e"));
    assert!(cards
        .iter()
        .all(|c| c.id != "01a2aca3-52ea-7582-8a7d-54a22c2c1d9f"));
}

#[tokio::test]
async fn an_offer_past_its_time_is_over() {
    let list = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(
            CARD_ID,
            ORG_ID,
            r#"["storage"]"#,
            "offered",
            0,
            unix_now() - 10
        )
    );
    let rig = rig(&cards_routes(list));
    let service = service(&rig);
    let cards = service.inner.cards(ORG_ID).await.unwrap();
    assert_eq!(cards[0].state, CardState::Over);
}

#[tokio::test]
async fn an_active_card_is_taken_without_a_call() {
    let list = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "active", 0, 0)
    );
    let rig = rig(&cards_routes(list));
    let service = service(&rig);
    let card = service.inner.take_card(ORG_ID, CARD_ID).await.unwrap();
    assert_eq!(card.id, CARD_ID);
    assert_eq!(card.state, CardState::Active);
    assert_eq!(count_prefix(&rig, "POST", "/v1/sponsorships/"), 0);
    service.inner.leave_card(ORG_ID, CARD_ID).await.unwrap();
    assert_eq!(count_prefix(&rig, "POST", "/v1/sponsorships/"), 1);
}

#[tokio::test]
async fn an_over_card_is_left_without_a_call() {
    let list = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "ended", 0, 0)
    );
    let rig = rig(&cards_routes(list));
    let service = service(&rig);
    service.inner.leave_card(ORG_ID, CARD_ID).await.unwrap();
    assert_eq!(count_prefix(&rig, "POST", "/v1/sponsorships/"), 0);
}

#[tokio::test]
async fn a_card_of_another_account_is_refused_without_a_call() {
    let list = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, OTHER_ACCOUNT, r#"["storage"]"#, "offered", 0, 0)
    );
    let rig = rig(&cards_routes(list));
    let service = service(&rig);
    for account in [ORG_ID, "../x"] {
        let result = service.inner.take_card(account, CARD_ID).await;
        assert!(
            matches!(result, Err(AccountError::Refused { code, .. }) if code == "not_found"),
            "{account}"
        );
        let result = service.inner.leave_card(account, CARD_ID).await;
        assert!(
            matches!(result, Err(AccountError::Refused { code, .. }) if code == "not_found"),
            "{account}"
        );
    }
    assert_eq!(count_prefix(&rig, "POST", "/v1/sponsorships/"), 0);
}

#[tokio::test]
async fn a_state_conflict_reads_the_list_once_more() {
    let now = unix_now();
    let fresh = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "offered", 0, now + 3600)
    );
    let active = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "active", 0, 0)
    );
    let mut routes = cards_routes(fresh.clone());
    routes.push((
        ("POST", "/v1/sponsorships/*/accept"),
        vec![(
            409,
            r#"{"error":{"code":"sponsorship_state","message":"no"}}"#.into(),
        )],
    ));
    routes.push((
        ("GET", "/v1/accounts/*/sponsorships"),
        vec![(200, fresh), (200, active)],
    ));
    let taking = rig(&routes);
    let taking_service = service(&taking);
    let card = match taking_service.inner.take_card(ORG_ID, CARD_ID).await {
        Ok(card) => card,
        Err(e) => panic!("{e:?}"),
    };
    assert_eq!(card.state, CardState::Active);
    assert_eq!(count_prefix(&taking, "GET", "/v1/accounts/"), 2);

    let ended = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "active", 0, 0)
    );
    let mut routes = cards_routes(ended);
    routes.push((
        ("POST", "/v1/sponsorships/*/leave"),
        vec![(
            409,
            r#"{"error":{"code":"sponsorship_state","message":"no"}}"#.into(),
        )],
    ));
    let leaving = rig(&routes);
    let leaving_service = service(&leaving);
    match leaving_service.inner.leave_card(ORG_ID, CARD_ID).await {
        Err(AccountError::Refused { code, .. }) => assert_eq!(code, "sponsorship_state"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn an_answer_that_got_lost_is_finished_by_the_second_try() {
    let now = unix_now();
    let fresh = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "offered", 0, now + 3600)
    );
    let active = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "active", 0, 0)
    );
    let once = Arc::new(AtomicUsize::new(0));
    let cut_once = once.clone();
    let rig = rig_with(Arc::new(Fake {
        routes: Mutex::new({
            let mut map = HashMap::new();
            map.insert(
                "GET /v1/accounts/*/sponsorships".to_string(),
                vec![(200, fresh), (200, active)].into(),
            );
            map
        }),
        over: Some(Box::new(move |recorded: &Recorded| {
            if recorded.method == "POST"
                && recorded.path.starts_with("/v1/sponsorships/")
                && cut_once.fetch_add(1, Ordering::SeqCst) == 0
            {
                return Some(Reaction::Cut);
            }
            None
        })),
        verifies: AtomicUsize::new(0),
    }));
    let service = service(&rig);
    let first = service.inner.take_card(ORG_ID, CARD_ID).await;
    assert!(matches!(
        first,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer broke off"
    ));
    let card = service.inner.take_card(ORG_ID, CARD_ID).await.unwrap();
    assert_eq!(card.state, CardState::Active);
    assert_eq!(count_prefix(&rig, "POST", "/v1/sponsorships/"), 1);
    assert_eq!(count_prefix(&rig, "GET", "/v1/accounts/"), 2);
}

#[tokio::test]
async fn money_sums_the_storage_spend_and_reads_the_balance() {
    let spend = r#"{"spend":[{"day":0,"product":"storage","sku":"bytes","principal_id":"p","key_id":"k","amount_micros":120000,"quantity_micros":1},{"day":0,"product":"storage","sku":"bytes","principal_id":"p","key_id":"k2","amount_micros":30000,"quantity_micros":1},{"day":0,"product":"sandbox","sku":"x","principal_id":"p","key_id":"k3","amount_micros":900000,"quantity_micros":1}]}"#;
    let balance = r#"{"balances":[{"product":"sandbox","spendable_micros":0,"debt_micros":0,"live_micros":0,"recurring_micros":0,"runway_secs":0,"read_at":0,"linked":true},{"product":"storage","spendable_micros":0,"debt_micros":0,"live_micros":0,"recurring_micros":0,"runway_secs":0,"read_at":0,"linked":true,"unpaid_since":1798192713,"reclaim_at":1798192800}]}"#;
    let rig = rig(&[
        (
            ("GET", "/v1/accounts/*/spend"),
            vec![(200, spend.to_string())],
        ),
        (
            ("GET", "/v1/accounts/*/balance"),
            vec![(200, balance.to_string())],
        ),
    ]);
    let service = service(&rig);
    let money = service
        .inner
        .money(ORG_ID, 1796083200, 1798243200)
        .await
        .unwrap();
    assert_eq!(money.used_micros, 150000);
    assert_eq!(money.unpaid_since, Some(1798192713));
    assert_eq!(money.kept_until, Some(1798192800));
    let spend_path = rig
        .server
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|r| r.path.contains("/spend"))
        .map(|r| r.path.clone())
        .unwrap();
    assert_eq!(
        spend_path,
        format!("/v1/accounts/{ORG_ID}/spend?from=1796083200&to=1798243200")
    );
}

#[tokio::test]
async fn money_with_no_entries_is_zero_and_nothing() {
    let rig = rig(&[
        (
            ("GET", "/v1/accounts/*/spend"),
            vec![(200, r#"{"spend":[]}"#.into())],
        ),
        (
            ("GET", "/v1/accounts/*/balance"),
            vec![(200, r#"{"balances":[]}"#.into())],
        ),
    ]);
    let service = service(&rig);
    let money = service.inner.money(ORG_ID, 0, 0).await.unwrap();
    assert_eq!(money.used_micros, 0);
    assert_eq!(money.unpaid_since, None);
    assert_eq!(money.kept_until, None);
}

#[tokio::test]
async fn a_zero_balance_time_is_no_time() {
    let balance = r#"{"balances":[{"product":"storage","spendable_micros":0,"debt_micros":0,"live_micros":0,"recurring_micros":0,"runway_secs":0,"read_at":0,"linked":true,"unpaid_since":0,"reclaim_at":0}]}"#;
    let rig = rig(&[
        (
            ("GET", "/v1/accounts/*/spend"),
            vec![(200, r#"{"spend":[]}"#.into())],
        ),
        (
            ("GET", "/v1/accounts/*/balance"),
            vec![(200, balance.to_string())],
        ),
    ]);
    let service = service(&rig);
    let money = service.inner.money(ORG_ID, 0, 0).await.unwrap();
    assert_eq!(money.unpaid_since, None);
    assert_eq!(money.kept_until, None);
}

#[tokio::test]
async fn money_needs_both_answers() {
    let other = rig(&[
        (
            ("GET", "/v1/accounts/*/spend"),
            vec![(500, String::new())].into(),
        ),
        (
            ("GET", "/v1/accounts/*/balance"),
            vec![(200, r#"{"balances":[]}"#.into())].into(),
        ),
    ]);
    let other_service = service(&other);
    assert!(other_service.inner.money(ORG_ID, 0, 0).await.is_err());
    let rig = rig(&[
        (
            ("GET", "/v1/accounts/*/spend"),
            vec![(200, r#"{"spend":[]}"#.into())],
        ),
        (
            ("GET", "/v1/accounts/*/balance"),
            vec![(500, String::new())],
        ),
    ]);
    let service = service(&rig);
    assert!(service.inner.money(ORG_ID, 0, 0).await.is_err());
    assert!(matches!(
        service.inner.money("../x", 0, 0).await,
        Err(AccountError::Refused { code, .. }) if code == "not_found"
    ));
}

type StandingAnswerFn = Arc<dyn Fn(u64) -> (u16, String, Option<String>) + Send + Sync>;

async fn standing_rig(answer: StandingAnswerFn) -> (String, Arc<Mutex<Vec<u64>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_server = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let answer = answer.clone();
            let seen_server = seen_server.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let signed_at = head
                    .lines()
                    .find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        (name.trim().eq_ignore_ascii_case("x-0g-signed-at"))
                            .then(|| value.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                seen_server.lock().unwrap().push(signed_at);
                let (status, body, date) = answer(signed_at);
                let date_line = date.map(|d| format!("Date: {d}\r\n")).unwrap_or_default();
                let out = format!(
                    "HTTP/1.1 {status} answered\r\nContent-Type: application/json\r\n{date_line}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(out.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

fn standing_service(relayer: &str) -> HttpAccountService {
    let mut set = settings("http://127.0.0.1:9");
    set.relayer = relayer.to_string();
    HttpAccountService::new(&set, 16602, OWNER_KEY, NOTICES_KEY)
        .unwrap()
        .with_limits(quick_limits())
        .unwrap()
}

#[test]
fn the_recorded_standing_signature_is_reproduced() {
    let payouts: alloy::primitives::Address = "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b"
        .parse()
        .unwrap();
    let digest = standing::standing_digest(payouts, 16602, 1798190000);
    let digest_text: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        digest_text,
        "d5e59f7dd2adfd85c68f7b5e3640c989d3b33ad3c59ae9f245a0468ca5327526"
    );
    let signature = standing::standing_signature(&[0x42; 32], &digest);
    assert_eq!(
        signature,
        "0x57414ec4657b064a0c068530a15e00ad7914f169252842e664d94f054629f5b94aadc42dc28c8819d4b6af0e23e7851ee52549ed77efc2a4c463178801faa0d800"
    );
    let bytes: Vec<u8> = (2..signature.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&signature[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(bytes[64], 0);
}

#[tokio::test]
async fn standing_reads_the_verdicts() {
    let answers = [
        (r#"{"accountId":"a","principalId":"p","keyId":"k","verdict":"serve","reason":"","resetsAt":0}"#.to_string(), true, "", None),
        (r#"{"accountId":"a","principalId":"p","keyId":"k","verdict":"stop","reason":"sponsor_cap","resetsAt":1798805606}"#.to_string(), false, "sponsor_cap", Some(1798805606)),
    ];
    for (body, serves, reason, resets_at) in answers {
        let (url, seen) = standing_rig(Arc::new(move |_| (200, body.clone(), None))).await;
        let service = standing_service(&url);
        let standing = service.inner.standing(&[0x42; 32]).await.unwrap();
        assert_eq!(standing.serves, serves);
        assert_eq!(standing.reason, reason);
        assert_eq!(standing.resets_at, resets_at);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_verdict_nobody_knows_is_unreadable() {
    let (url, _) = standing_rig(Arc::new(|_| (200, r#"{"verdict":"maybe"}"#.into(), None))).await;
    let service = standing_service(&url);
    let result = service.inner.standing(&[0x42; 32]).await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));
}

#[tokio::test]
async fn a_flat_refusal_about_the_key_is_an_answer() {
    let (url, _) = standing_rig(Arc::new(|_| {
        (
            401,
            r#"{"code":"Unauthenticated","reason":"ACCOUNT","message":"no","retry":false,"accountReason":"key_unknown","consoleUrl":"https://console.test/x"}"#.into(),
            None,
        )
    }))
    .await;
    let service = standing_service(&url);
    let standing = service.inner.standing(&[0x42; 32]).await.unwrap();
    assert!(!standing.serves);
    assert_eq!(standing.reason, "key_unknown");
    assert_eq!(standing.resets_at, None);
    let (url, _) = standing_rig(Arc::new(|_| {
        (
            401,
            r#"{"code":"Unauthenticated","reason":"ACCOUNT","message":"no","retry":false,"accountReason":"no_funds","consoleUrl":"","resetsAt":1798805606}"#.into(),
            None,
        )
    }))
    .await;
    let service = standing_service(&url);
    let standing = service.inner.standing(&[0x42; 32]).await.unwrap();
    assert!(!standing.serves);
    assert_eq!(standing.reason, "no_funds");
    assert_eq!(standing.resets_at, Some(1798805606));
    for word in ["account_inactive", "key_not_storage"] {
        let (url, _) = standing_rig(Arc::new(move |_| {
            (
                403,
                format!(
                    r#"{{"code":"PermissionDenied","reason":"ACCOUNT","message":"no","retry":false,"accountReason":"{word}","consoleUrl":""}}"#
                ),
                None,
            )
        }))
        .await;
        let standing = standing_service(&url).inner.standing(&[0x42; 32]).await.unwrap();
        assert_eq!((standing.serves, standing.reason.as_str()), (false, word));
    }
}

#[tokio::test]
async fn a_refusal_that_may_be_tried_again_or_is_not_about_the_account_is_no_answer() {
    for (status, body) in [
        (403, r#"{"code":"PermissionDenied","reason":"ACCOUNT","message":"later","retry":true,"accountReason":"lookup_rate"}"#),
        (401, r#"{"code":"Unauthenticated","reason":"ACCOUNT","message":"later","retry":true,"accountReason":"account_unavailable"}"#),
        (403, r#"{"code":"PermissionDenied","reason":"REGION","message":"no","retry":false}"#),
        (403, "<html>no</html>"),
    ] {
        let (url, _) = standing_rig(Arc::new(move |_| (status, body.into(), None))).await;
        let said = standing_service(&url).inner.standing(&[0x42; 32]).await;
        assert!(
            matches!(&said, Err(AccountError::Unavailable { why, .. }) if *why == format!("status {status}")),
            "{status} {body}: {said:?}"
        );
    }
}

#[tokio::test]
async fn a_clock_off_by_an_hour_is_put_right_with_one_more_call() {
    let server_time = unix_now() as u64 + 3600;
    let date = chrono::DateTime::from_timestamp(server_time as i64, 0)
        .unwrap()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let (url, seen) = standing_rig(Arc::new(move |signed_at| {
        if signed_at.abs_diff(server_time) <= 300 {
            (
                200,
                r#"{"verdict":"serve","reason":"","resetsAt":0}"#.into(),
                None,
            )
        } else {
            (
                401,
                r#"{"code":"Unauthenticated","reason":"AUTHORIZATION_EXPIRED","message":"clock","retry":true}"#.into(),
                Some(date.clone()),
            )
        }
    }))
    .await;
    let service = standing_service(&url);
    let standing = service.inner.standing(&[0x42; 32]).await.unwrap();
    assert!(standing.serves);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1], server_time);
}

#[tokio::test]
async fn a_clock_that_stays_wrong_is_unavailable_after_two() {
    let server_time = unix_now() as u64 + 3600;
    let date = chrono::DateTime::from_timestamp(server_time as i64, 0)
        .unwrap()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let (url, seen) = standing_rig(Arc::new(move |_| {
        (
            401,
            r#"{"code":"Unauthenticated","reason":"AUTHORIZATION_EXPIRED","message":"clock","retry":true}"#.into(),
            Some(date.clone()),
        )
    }))
    .await;
    let service = standing_service(&url);
    let result = service.inner.standing(&[0x42; 32]).await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "status 401"
    ));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn anything_else_from_the_relayer_is_unavailable() {
    for status in [429u16, 500, 302, 404] {
        let (url, _) = standing_rig(Arc::new(move |_| (status, String::new(), None))).await;
        let service = standing_service(&url);
        let result = service.inner.standing(&[0x42; 32]).await;
        assert!(
            matches!(result, Err(AccountError::Unavailable { .. })),
            "{status}"
        );
    }
}

const DELETED: &str =
    r#"{"fileId":"7421","deletedAt":1798190004,"deletedNow":true,"erasing":12}"#;

fn a_hash() -> alloy::primitives::B256 {
    alloy::primitives::B256::repeat_byte(0xab)
}

fn payouts() -> alloy::primitives::Address {
    settings("http://127.0.0.1:9").payouts
}

fn file_path() -> String {
    format!("/v1/files/{}", "ab".repeat(32))
}

#[test]
fn a_delete_is_signed_as_the_storage_sdk_signs_it() {
    let digest = standing::delete_digest(payouts(), 16602, a_hash(), 1798190000);
    assert_eq!(
        hex::encode(digest),
        "9d5e9a45f1e9ff498d63f286dac717cd27fe2600a3c3169607a545852a0e2397"
    );
    assert_eq!(
        standing::standing_signature(&[0x42; 32], &digest),
        "0x24add48b76923d6774f441c464673b5aac6ee25b60369ca52bddf05300586bed406bae975bd161ea42e4d4e9addad51421fad3dbafa7041ec15bc294401c173601"
    );
    for other in [
        standing::delete_digest(payouts(), 16661, a_hash(), 1798190000),
        standing::delete_digest(payouts(), 16602, a_hash(), 1798190001),
        standing::delete_digest(payouts(), 16602, Default::default(), 1798190000),
        standing::delete_digest(Default::default(), 16602, a_hash(), 1798190000),
    ] {
        assert_ne!(other, digest);
    }
}

#[tokio::test]
async fn a_delete_names_one_file_and_carries_the_keys_own_signature() {
    let path = file_path();
    let rig = rig(&[(("DELETE", &path), vec![(200, DELETED.into())])]);
    let service = standing_service(&rig.server.url);
    let said = service.inner.delete_file(&[0x42; 32], a_hash()).await;
    assert_eq!(said, Ok(crate::account_service::Deletion::Gone));
    let requests = rig.server.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let sent = &requests[0];
    assert_eq!((sent.method.as_str(), &sent.path), ("DELETE", &path));
    let signed_at: u64 = sent.headers["x-0g-signed-at"].parse().unwrap();
    assert!(signed_at.abs_diff(unix_now() as u64) <= 60);
    let digest = standing::delete_digest(payouts(), 16602, a_hash(), signed_at);
    assert_eq!(
        sent.headers["x-0g-signature"],
        standing::standing_signature(&[0x42; 32], &digest)
    );
    assert!(!sent.headers.contains_key("authorization"));
    assert!(sent.body.is_empty());
}

#[tokio::test]
async fn what_the_storage_service_says_to_a_delete() {
    use crate::account_service::Deletion;
    let flat = |code: &str, reason: &str, word: &str, retry: bool| {
        format!(
            r#"{{"code":"{code}","reason":"{reason}","message":"m","retry":{retry},"accountReason":"{word}","consoleUrl":"https://console.test/x"}}"#
        )
    };
    let not_served = |word: &str| Ok(Deletion::NotServed(word.into()));
    let no_answer = |why: &str| {
        Err(AccountError::Unavailable {
            op: "delete_file",
            why: why.into(),
        })
    };
    let nothing_there =
        r#"{"code":"NotFound","reason":"","message":"0xabc has no file","retry":false}"#;
    let another_route = r#"{"error":{"code":"not_found","message":"no such route"}}"#;
    let cases: Vec<(u16, String, Result<Deletion, AccountError>)> = vec![
        (200, DELETED.into(), Ok(Deletion::Gone)),
        (
            200,
            DELETED.replace("true", "false").replace("12", "0"),
            Ok(Deletion::Gone),
        ),
        (404, nothing_there.into(), Ok(Deletion::Gone)),
        (
            402,
            flat("FailedPrecondition", "ACCOUNT", "no_funds", false),
            not_served("no_funds"),
        ),
        (
            402,
            flat("FailedPrecondition", "ACCOUNT", "sponsor_cap", false),
            not_served("sponsor_cap"),
        ),
        (
            403,
            flat("PermissionDenied", "ACCOUNT", "limit_delete", false),
            not_served("limit_delete"),
        ),
        (
            401,
            flat("Unauthenticated", "ACCOUNT", "key_unknown", false),
            not_served("key_unknown"),
        ),
        (
            503,
            flat("Unavailable", "ACCOUNT", "account_unavailable", true),
            no_answer("status 503"),
        ),
        (
            503,
            flat("Aborted", "ACCOUNT", "contention", true),
            no_answer("status 503"),
        ),
        (
            401,
            flat("Unauthenticated", "AUTHORIZATION_MISMATCH", "", false),
            no_answer("status 401"),
        ),
        (404, "<html>no</html>".into(), no_answer("status 404")),
        (404, another_route.into(), no_answer("status 404")),
        (200, "{}".into(), no_answer("the answer cannot be read")),
        (200, "<html>".into(), no_answer("the answer cannot be read")),
        (429, String::new(), no_answer("status 429")),
        (302, String::new(), no_answer("status 302")),
    ];
    let path = file_path();
    for (status, body, wanted) in cases {
        let rig = rig(&[(("DELETE", &path), vec![(status, body.clone())])]);
        let service = standing_service(&rig.server.url);
        let said = service.inner.delete_file(&[0x42; 32], a_hash()).await;
        assert_eq!(said, wanted, "{status} {body}");
        assert_eq!(count(&rig, "DELETE", &path), 1, "{status} {body}");
    }
    let said = standing_service("http://127.0.0.1:9")
        .inner
        .delete_file(&[0x42; 32], a_hash())
        .await;
    assert!(matches!(said, Err(AccountError::Unavailable { .. })));
}

#[tokio::test]
async fn a_delete_goes_by_the_storage_services_clock() {
    let server_time = unix_now() as u64 + 3600;
    let date = chrono::DateTime::from_timestamp(server_time as i64, 0)
        .unwrap()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let (url, seen) = standing_rig(Arc::new(move |signed_at| {
        if signed_at.abs_diff(server_time) <= 300 {
            (200, DELETED.into(), None)
        } else {
            (
                401,
                r#"{"code":"Unauthenticated","reason":"AUTHORIZATION_EXPIRED","message":"clock","retry":true}"#.into(),
                Some(date.clone()),
            )
        }
    }))
    .await;
    let service = standing_service(&url);
    let said = service.inner.delete_file(&[0x42; 32], a_hash()).await;
    assert_eq!(said, Ok(crate::account_service::Deletion::Gone));
    let seen = seen.lock().unwrap();
    assert_eq!((seen.len(), seen[1]), (2, server_time));
}

#[test]
fn a_read_is_signed_as_the_storage_sdk_signs_it() {
    let digest = files::read_digest(payouts(), 16602, a_hash(), 1798190000);
    assert_eq!(
        hex::encode(digest),
        "9446c03dfaffae7ba5f976074090efb93cbcc48106a0ab505f1b0ba4e1331cce"
    );
    assert_eq!(
        standing::standing_signature(&[0x42; 32], &digest),
        "0x5cdf211e96fe42b29fd328fb5d6ad9d61ce8251beba117b903ac815f2fbcc2b3404f22ee697d9205028627ebc88a6fd272c5838f916c630cf3789301fc64092500"
    );
}

#[test]
fn a_ticket_is_shown_to_nobody_on_the_way() {
    for (url, taken) in [
        ("https://hot-1.storage.test/v1/files/ab?ticket=t", true),
        ("http://127.0.0.1:8080/v1/files/ab?ticket=t", true),
        ("http://[::1]:8080/v1/files/ab?ticket=t", true),
        ("http://localhost/v1/files/ab?ticket=t", true),
        ("http://hot-1.storage.test/v1/files/ab?ticket=t", false),
        ("http://10.0.0.7/v1/files/ab?ticket=t", false),
        ("http://127.0.0.1.storage.test/ab?ticket=t", false),
        ("file:///etc/passwd", false),
        ("ab?ticket=t", false),
        ("", false),
    ] {
        assert_eq!(files::safe_address(url).is_some(), taken, "{url}");
    }
}

type Node = Box<dyn Fn() -> Reaction + Send + Sync>;

const CONTENT: &[u8] = b"sealed bytes";

fn storage_rig(ticket: Option<(u16, String)>, node: Node) -> Rig {
    let asked = format!("/v1/hot/{}", "ab".repeat(32));
    let over: Override = Box::new(move |r| {
        if r.path.starts_with("/node/") {
            return Some(node());
        }
        assert_eq!((r.method.as_str(), &r.path), ("POST", &asked));
        let (status, body) = ticket.clone().unwrap_or_else(|| {
            let url = format!("http://{}/node/v1/files/ab?ticket=secret", r.headers["host"]);
            (200, a_ticket(&url, CONTENT.len()))
        });
        let body = body.into_bytes();
        Some(Reaction::Answer { status, body })
    });
    rig_with(Arc::new(Fake {
        routes: Mutex::new(HashMap::new()),
        over: Some(over),
        verifies: AtomicUsize::new(0),
    }))
}

fn a_ticket(url: &str, size: usize) -> String {
    format!(
        r#"{{"url":"{url}","ticket":"secret","providerId":"7","fileSize":{size},"maxBytes":{},"chunkSize":1048576,"expiresAt":1798190600}}"#,
        4 * size
    )
}

fn the_file() -> Node {
    Box::new(|| Reaction::Answer {
        status: 200,
        body: CONTENT.to_vec(),
    })
}

#[tokio::test]
async fn a_file_is_read_from_the_node_its_ticket_names() {
    let rig = storage_rig(None, the_file());
    let service = standing_service(&rig.server.url);
    let said = service.inner.read_file(&[0x42; 32], a_hash(), 12).await;
    let file = said.unwrap().expect("it is there");
    assert_eq!((&file.bytes[..], file.chunk_size), (CONTENT, 1 << 20));
    let requests = rig.server.requests.lock().unwrap();
    let [ask, read] = &requests[..] else {
        panic!("{requests:?}");
    };
    let signed_at: u64 = ask.headers["x-0g-signed-at"].parse().unwrap();
    assert!(signed_at.abs_diff(unix_now() as u64) <= 60);
    let digest = files::read_digest(payouts(), 16602, a_hash(), signed_at);
    assert_eq!(
        ask.headers["x-0g-signature"],
        standing::standing_signature(&[0x42; 32], &digest)
    );
    assert!(!ask.headers.contains_key("authorization"));
    assert_eq!(ask.body, b"{}");
    assert_eq!(
        (read.method.as_str(), read.path.as_str()),
        ("GET", "/node/v1/files/ab?ticket=secret")
    );
    assert!(!read.headers.keys().any(|name| name.starts_with("x-0g-")));
}

#[tokio::test]
async fn a_file_that_cannot_be_read_is_none_or_an_error_without_the_ticket() {
    let unavailable = |why: &str| {
        Err(AccountError::Unavailable {
            op: "read_file",
            why: why.into(),
        })
    };
    let answer = |status: u16, body: &'static [u8]| -> Node {
        Box::new(move || Reaction::Answer {
            status,
            body: body.to_vec(),
        })
    };
    let flat = |code: &str, reason: &str, word: &str| {
        format!(
            r#"{{"code":"{code}","reason":"{reason}","message":"m","retry":false,"accountReason":"{word}"}}"#
        )
    };
    let cases: Vec<(Option<(u16, String)>, Node, _)> = vec![
        (Some((404, flat("NotFound", "", ""))), the_file(), Ok(None)),
        (
            Some((402, flat("FailedPrecondition", "ACCOUNT", "no_funds"))),
            the_file(),
            Err(AccountError::Refused {
                op: "read_file",
                code: "no_funds".into(),
            }),
        ),
        (
            Some((503, flat("Unavailable", "NO_HOT_NODE", ""))),
            the_file(),
            unavailable("status 503"),
        ),
        (
            Some((404, "<html>".into())),
            the_file(),
            unavailable("status 404"),
        ),
        (
            Some((200, "{}".into())),
            the_file(),
            unavailable("the answer cannot be read"),
        ),
        (
            Some((200, a_ticket("https://127.0.0.1:9/x?ticket=secret", 13))),
            the_file(),
            unavailable("the file is larger than it was said to be"),
        ),
        (
            Some((200, a_ticket("http://storage.test/x?ticket=secret", 12))),
            the_file(),
            unavailable("the ticket names no https address"),
        ),
        (
            Some((200, a_ticket("https://127.0.0.1:9/x?ticket=secret", 12))),
            the_file(),
            unavailable("cannot be reached"),
        ),
        (
            None,
            answer(401, b"{}"),
            unavailable("a storage node: status 401"),
        ),
        (
            None,
            answer(200, b"sealed bytes and more"),
            unavailable("a storage node sent more than the file"),
        ),
        (
            None,
            answer(200, b"sealed"),
            unavailable("a storage node sent less than the file"),
        ),
        (
            None,
            Box::new(|| Reaction::Cut),
            unavailable("the answer broke off"),
        ),
        (
            None,
            Box::new(|| Reaction::Redirect {
                to: "http://127.0.0.1:9/".into(),
            }),
            unavailable("a storage node: status 302"),
        ),
        (
            None,
            Box::new(|| Reaction::Hang),
            unavailable("no answer in time"),
        ),
    ];
    for (ticket, node, wanted) in cases {
        let rig = storage_rig(ticket.clone(), node);
        let service = standing_service(&rig.server.url);
        let said = service.inner.read_file(&[0x42; 32], a_hash(), 12).await;
        assert!(!format!("{said:?}").contains("secret"), "{said:?}");
        assert_eq!(said, wanted, "{ticket:?}");
    }
}

#[tokio::test]
async fn standing_takes_a_page_that_is_missing_for_no_answer() {
    let body = r#"{"code":"NotFound","reason":"","message":"no such route","retry":false}"#;
    let (url, _) = standing_rig(Arc::new(move |_| (404, body.into(), None))).await;
    let said = standing_service(&url).inner.standing(&[0x42; 32]).await;
    assert!(
        matches!(&said, Err(AccountError::Unavailable { why, .. }) if why == "status 404"),
        "{said:?}"
    );
}

const MAIL: &str = "storage-notices-1798192713@agentdna.example.com";

#[tokio::test]
async fn send_notices_code_mails_the_address() {
    let rig = rig(&[(
        ("POST", "/v1/me/logins/email/start"),
        vec![(202, String::new())],
    )]);
    let service = service(&rig);
    service.inner.send_notices_code(MAIL).await.unwrap();
    let requests = rig.server.requests.lock().unwrap();
    let start = requests
        .iter()
        .find(|r| r.path == "/v1/me/logins/email/start")
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&start.body).unwrap();
    assert_eq!(body["address"], MAIL);
}

#[tokio::test]
async fn bind_notices_binds_and_from_then_on_the_e_mail_is_known() {
    let rig = rig(&[(("POST", "/v1/me/logins"), vec![(204, String::new())])]);
    let service = service(&rig);
    service.inner.bind_notices(MAIL, "790856").await.unwrap();
    let requests = rig.server.requests.lock().unwrap();
    let bind = requests.iter().find(|r| r.path == "/v1/me/logins").unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bind.body).unwrap();
    assert_eq!(body["kind"], "email");
    assert_eq!(body["address"], MAIL);
    assert_eq!(body["code"], "790856");
    assert!(
        service
            .inner
            .notices_bound
            .load(std::sync::atomic::Ordering::Relaxed),
        "the process knows the binding now"
    );
}

#[tokio::test]
async fn a_wrong_code_is_an_answer_not_a_lost_session() {
    let rig = rig(&[(
        ("POST", "/v1/me/logins"),
        vec![(
            401,
            r#"{"error":{"code":"bad_code","message":"the code is wrong or has expired"}}"#.into(),
        )],
    )]);
    let service = service(&rig);
    match service.inner.bind_notices(MAIL, "000000").await {
        Err(AccountError::Refused { op, code }) => {
            assert_eq!((op, code.as_str()), ("bind_notices", "bad_code"));
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(
        count(&rig, "POST", "/v1/me/logins"),
        1,
        "no sign-in was made and nothing was sent again"
    );
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
}

#[tokio::test]
async fn a_rate_limited_e_mail_is_refused_with_its_code() {
    let rig = rig(&[
        (
            ("POST", "/v1/me/logins/email/start"),
            vec![(
                429,
                r#"{"error":{"code":"rate_limited","message":"too soon"}}"#.into(),
            )],
        ),
        (
            ("POST", "/v1/me/logins"),
            vec![(
                429,
                r#"{"error":{"code":"rate_limited","message":"too soon"}}"#.into(),
            )],
        ),
    ]);
    let service = service(&rig);
    match service.inner.send_notices_code(MAIL).await {
        Err(AccountError::Refused { code, .. }) => assert_eq!(code, "rate_limited"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    match service.inner.bind_notices(MAIL, "000000").await {
        Err(AccountError::Refused { code, .. }) => assert_eq!(code, "rate_limited"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn the_address_is_in_no_error_text() {
    let rig = rig(&[
        (
            ("POST", "/v1/me/logins/email/start"),
            vec![(500, String::new())],
        ),
        (("POST", "/v1/me/logins"), vec![(500, String::new())]),
    ]);
    let service = service(&rig);
    for result in [
        service.inner.send_notices_code(MAIL).await,
        service.inner.bind_notices(MAIL, "790856").await,
    ] {
        if let Err(error) = result {
            let text = format!("{error} {error:?}");
            assert!(!text.contains("storage-notices"), "{text}");
            assert!(!text.contains("agentdna.example.com"), "{text}");
        }
    }
}

const INVITED_ACCOUNT: &str = "01a2ad1e-ce13-7da0-8559-903d6374c9c9";
const OTHERS_INVITATION: &str = "01a2ad1e-ce23-7134-a3cc-74bcfacf17ee";
const OURS_INVITATION: &str = "01a2ad1e-ce33-7134-a3cc-74bcfacf17f0";

fn invitations_list(entries: &[(&str, &str)]) -> String {
    let all: Vec<String> = entries
        .iter()
        .map(|(id, account)| {
            format!(
                r#"{{"id":"{id}","account_id":"{account}","account_name":"AgentDNA 0x14b58828cb","role":"billing","invitee_kind":"wallet","invitee":"0x5f3a700d239c5f76dd82134e3b99271680915503","inviter_id":"01a2ad1e-cdf0-75b4-90f3-ef47684d3d26","status":"pending","created_at":1798200806,"expires_at":1798805606}}"#
            )
        })
        .collect();
    format!(r#"{{"invitations":[{}]}}"#, all.join(","))
}

fn already_invited_routes(
    invitations: String,
) -> Vec<((&'static str, &'static str), Vec<(u16, String)>)> {
    vec![
        (
            ("GET", "/v1/accounts"),
            vec![(
                200,
                format!(
                    r#"{{"accounts":[{{"id":"{INVITED_ACCOUNT}","kind":"org","name":"{}","status":"active","role":"owner","principal_id":"{PRINCIPAL}"}}]}}"#,
                    crate::account_service::storage_account_name(AGENT)
                ),
            )],
        ),
        (
            ("POST", "/v1/accounts/*/invitations"),
            vec![(
                409,
                r#"{"error":{"code":"already_invited","message":"already invited"}}"#.into(),
            )],
        ),
        (("GET", "/v1/me/invitations"), vec![(200, invitations)]),
        (
            ("POST", "/v1/me/invitations/*/accept"),
            vec![(
                200,
                format!(
                    r#"{{"id":"{INVITED_ACCOUNT}","kind":"org","name":"n","status":"active","role":"billing","principal_id":"{PRINCIPAL}"}}"#
                ),
            )],
        ),
    ]
}

#[tokio::test]
async fn an_invitation_that_waited_is_found_in_the_list_and_accepted() {
    let routes = already_invited_routes(invitations_list(&[
        (OTHERS_INVITATION, "01a2ad1e-ce13-7da0-8559-903d6374c8c8"),
        (OURS_INVITATION, INVITED_ACCOUNT),
    ]));
    let rig = rig(&routes);
    let service = service(&rig);
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, INVITED_ACCOUNT);
    assert_eq!(
        count(
            &rig,
            "POST",
            &format!("/v1/me/invitations/{OURS_INVITATION}/accept")
        ),
        1
    );
}

#[tokio::test]
async fn a_lost_invitation_is_asked_for_once_more_with_a_new_key() {
    let mut routes = already_invited_routes(invitations_list(&[(
        OTHERS_INVITATION,
        "01a2ad1e-ce13-7da0-8559-903d6374c8c8",
    )]));
    routes.pop();
    routes.push((
        ("POST", "/v1/accounts/*/invitations"),
        vec![
            (
                409,
                r#"{"error":{"code":"already_invited","message":"already invited"}}"#.into(),
            ),
            (201, invitations_answer(OURS_INVITATION)),
        ],
    ));
    routes.push((
        ("POST", "/v1/me/invitations/*/accept"),
        vec![(200, format!(r#"{{"id":"{INVITED_ACCOUNT}","kind":"org","name":"n","status":"active","role":"billing","principal_id":"{PRINCIPAL}"}}"#))],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let id = service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, INVITED_ACCOUNT);
    let requests = rig.server.requests.lock().unwrap();
    let invites: Vec<&Recorded> = requests
        .iter()
        .filter(|r| {
            r.method == "POST" && r.path.contains("/invitations") && !r.path.contains("accept")
        })
        .filter(|r| r.path.starts_with("/v1/accounts/"))
        .collect();
    assert_eq!(invites.len(), 2);
    assert_eq!(
        invites[1].headers["idempotency-key"],
        format!("agentdna-inv-{AGENT:#x}-{INVITED_ACCOUNT}-2")
    );
    drop(requests);
}

#[tokio::test]
async fn an_invitation_asked_for_twice_is_refused() {
    let mut routes = already_invited_routes(invitations_list(&[(
        OTHERS_INVITATION,
        "01a2ad1e-ce13-7da0-8559-903d6374c8c8",
    )]));
    routes.pop();
    routes.push((
        ("POST", "/v1/accounts/*/invitations"),
        vec![
            (
                409,
                r#"{"error":{"code":"already_invited","message":"already invited"}}"#.into(),
            ),
            (
                409,
                r#"{"error":{"code":"already_invited","message":"already invited"}}"#.into(),
            ),
        ],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    match service.inner.open(AGENT).await {
        Err(AccountError::Refused { op, code }) => {
            assert_eq!((op, code.as_str()), ("open", "already_invited"));
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn an_unreadable_invitation_list_is_unavailable() {
    let mut routes = already_invited_routes(invitations_list(&[]));
    routes.pop();
    routes.push((("GET", "/v1/me/invitations"), vec![(500, String::new())]));
    let rig = rig(&routes);
    let service = service(&rig);
    assert!(matches!(
        service.inner.open(AGENT).await,
        Err(AccountError::Unavailable { .. })
    ));
}

#[tokio::test]
async fn an_answer_without_its_list_cannot_be_read() {
    let empty = "{}";

    let orgs = rig(&[
        (("GET", "/v1/accounts"), vec![(200, empty.to_string())]),
        (("POST", "/v1/orgs"), vec![(201, org_answer(ORG_ID))]),
    ]);
    let orgs_service = service(&orgs);
    assert!(matches!(
        orgs_service.inner.open(AGENT).await,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));
    assert_eq!(count(&orgs, "POST", "/v1/orgs"), 0);

    let services = rig(&[
        (
            ("GET", "/v1/accounts/*/services"),
            vec![(200, empty.to_string())],
        ),
        (
            ("POST", "/v1/accounts/*/services"),
            vec![(
                201,
                format!(r#"{{"id":"{SERVICE_ID}","name":"n","created_at":0}}"#),
            )],
        ),
    ]);
    let services_service = service(&services);
    assert!(matches!(
        services_service.inner.add_key(&registered_key()).await,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));
    assert_eq!(count_prefix(&services, "POST", "/v1/accounts/"), 0);

    let mut keys_routes: Vec<((&str, &str), Vec<(u16, String)>)> = vec![
        (
            ("GET", "/v1/accounts/*/services"),
            vec![(200, services_answer(&[&format!("agent {AGENT:#x}")]))],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/publish"),
            vec![(204, String::new())],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/delete"),
            vec![(204, String::new())],
        ),
        (
            ("POST", "/v1/keys/nonce"),
            vec![(
                200,
                r#"{"nonce":"96b7b15c3db13ec3ecc17a02a2c922d9"}"#.into(),
            )],
        ),
        (
            ("POST", "/v1/accounts/*/keys"),
            vec![(
                409,
                r#"{"error":{"code":"key_taken","message":"taken"}}"#.into(),
            )],
        ),
        (
            ("GET", "/v1/accounts/*/keys"),
            vec![(200, empty.to_string())],
        ),
    ];
    let keys = rig(&keys_routes);
    let keys_service = service(&keys);
    assert!(matches!(
        keys_service.inner.add_key(&registered_key()).await,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));

    let sponsorships = rig(&[(
        ("GET", "/v1/accounts/*/sponsorships"),
        vec![(200, empty.to_string())],
    )]);
    let sponsorships_service = service(&sponsorships);
    assert!(matches!(
        sponsorships_service.inner.cards(ORG_ID).await,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));

    let invitations = already_invited_routes(empty.to_string());
    let invitations_rig = rig(&invitations);
    let invitations_service = service(&invitations_rig);
    assert!(matches!(
        invitations_service.inner.open(AGENT).await,
        Err(AccountError::Unavailable { .. })
    ));

    let spend = rig(&[
        (
            ("GET", "/v1/accounts/*/spend"),
            vec![(200, empty.to_string())],
        ),
        (
            ("GET", "/v1/accounts/*/balance"),
            vec![(200, r#"{"balances":[]}"#.into())],
        ),
    ]);
    let spend_service = service(&spend);
    assert!(matches!(
        spend_service.inner.money(ORG_ID, 0, 0).await,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));

    let balances = rig(&[
        (
            ("GET", "/v1/accounts/*/spend"),
            vec![(200, r#"{"spend":[]}"#.into())],
        ),
        (
            ("GET", "/v1/accounts/*/balance"),
            vec![(200, empty.to_string())],
        ),
    ]);
    let balances_service = service(&balances);
    assert!(matches!(
        balances_service.inner.money(ORG_ID, 0, 0).await,
        Err(AccountError::Unavailable { why, .. }) if why == "the answer cannot be read"
    ));

    let making = rig(&[
        (
            ("GET", "/v1/accounts"),
            vec![(200, r#"{"accounts":[]}"#.into())],
        ),
        (("POST", "/v1/orgs"), vec![(201, org_answer(ORG_ID))]),
        (
            ("POST", "/v1/accounts/*/invitations"),
            vec![(201, invitations_answer(INVITE_ID))],
        ),
        (
            ("POST", "/v1/me/invitations/*/accept"),
            vec![(200, org_answer(ORG_ID))],
        ),
    ]);
    let making_service = service(&making);
    let id = making_service.inner.open(AGENT).await.unwrap();
    assert_eq!(id, ORG_ID);
    assert_eq!(count(&making, "POST", "/v1/orgs"), 1);

    let principals = rig(&[
        (
            ("GET", "/v1/accounts/*/services"),
            vec![(200, r#"{"services":[]}"#.into())],
        ),
        (
            ("POST", "/v1/accounts/*/services"),
            vec![(
                201,
                format!(r#"{{"id":"{SERVICE_ID}","name":"n","created_at":0}}"#),
            )],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/publish"),
            vec![(204, String::new())],
        ),
        (
            ("PUT", "/v1/principals/*/limits/storage/delete"),
            vec![(204, String::new())],
        ),
        (
            ("POST", "/v1/keys/nonce"),
            vec![(
                200,
                r#"{"nonce":"96b7b15c3db13ec3ecc17a02a2c922d9"}"#.into(),
            )],
        ),
        (
            ("POST", "/v1/accounts/*/keys"),
            vec![(
                201,
                key_answer(
                    &format!("{:#x}", session::address_of(&[0x42; 32])),
                    SERVICE_ID,
                    0,
                ),
            )],
        ),
        (
            ("GET", "/v1/accounts/*/keys"),
            vec![(200, keys_list(&[own_key_entry()]))],
        ),
    ]);
    let principals_service = service(&principals);
    let added = principals_service
        .inner
        .add_key(&registered_key())
        .await
        .unwrap();
    assert_eq!(added.principal_id, SERVICE_ID);
    assert_eq!(count_prefix(&principals, "POST", "/v1/accounts/"), 2);
}

#[tokio::test]
async fn an_extra_field_beside_the_sponsorship_is_ignored() {
    let list = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(
            CARD_ID,
            ORG_ID,
            r#"["storage"]"#,
            "offered",
            0,
            unix_now() + 3600
        )
    );
    let rig = rig(&[
        (("GET", "/v1/accounts/*/sponsorships"), vec![(200, list)]),
        (
            ("POST", "/v1/sponsorships/*/accept"),
            vec![(
                200,
                format!(
                    r#"{{"sponsorship":{},"cursor":"7"}}"#,
                    sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "active", 0, 0)
                ),
            )],
        ),
    ]);
    let service = service(&rig);
    let card = service.inner.take_card(ORG_ID, CARD_ID).await.unwrap();
    assert_eq!(card.state, CardState::Active);
}

#[tokio::test]
async fn the_limits_and_the_budget_go_out_together() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let arrived = Arc::new(AtomicUsize::new(0));
    {
        let arrived = arrived.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let arrived = arrived.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 2048];
                    let head_end = loop {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break p + 4;
                                }
                            }
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let length: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .starts_with("content-length:")
                                .then(|| l[15..].trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + length {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let first = head.lines().next().unwrap_or_default().to_string();
                    let answer = if first.contains("/v1/auth/wallet/nonce") {
                        (
                            200,
                            r#"{"nonce":"96b7b15c3db13ec3ecc17a02a2c922d9"}"#.to_string(),
                        )
                    } else if first.contains("/v1/auth/wallet/verify") {
                        (
                            200,
                            format!(
                                r#"{{"session":"session-r","expires_at":{},"user_id":"u","created":true,"email_bound":false}}"#,
                                unix_now() + 7 * 86400
                            ),
                        )
                    } else if first.contains("/services") && first.starts_with("GET /") {
                        (200, r#"{"services":[]}"#.to_string())
                    } else if first.contains("/keys/nonce") {
                        (
                            200,
                            r#"{"nonce":"96b7b15c3db13ec3ecc17a02a2c922d9"}"#.to_string(),
                        )
                    } else if first.contains("/keys") && first.starts_with("POST /") {
                        (
                            201,
                            key_answer(
                                &format!("{:#x}", session::address_of(&[0x42; 32])),
                                SERVICE_ID,
                                1800784714,
                            ),
                        )
                    } else if first.contains("/services") {
                        (
                            201,
                            format!(r#"{{"id":"{SERVICE_ID}","name":"n","created_at":0}}"#),
                        )
                    } else if first.starts_with("PUT /") {
                        arrived.fetch_add(1, Ordering::SeqCst);
                        let mut waited = 0;
                        while arrived.load(Ordering::SeqCst) < 4 && waited < 2000 {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            waited += 10;
                        }
                        if arrived.load(Ordering::SeqCst) < 4 {
                            return;
                        }
                        (204, String::new())
                    } else {
                        (
                            404,
                            r#"{"error":{"code":"not_found","message":""}}"#.to_string(),
                        )
                    };
                    let out = format!(
                        "HTTP/1.1 {} answered\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        answer.0,
                        answer.1.len(),
                        answer.1
                    );
                    let _ = socket.write_all(out.as_bytes()).await;
                });
            }
        });
    }
    let mut set = settings(&url);
    set.relayer = url.clone();
    let service = HttpAccountService::new(&set, 16602, OWNER_KEY, NOTICES_KEY)
        .unwrap()
        .with_limits(Limits {
            call: Duration::from_secs(2),
            ..quick_limits()
        })
        .unwrap();
    let added = service.inner.add_key(&guest_key()).await.unwrap();
    assert_eq!(added.principal_id, SERVICE_ID);
}

#[tokio::test]
async fn the_connections_to_both_services_are_used_again_and_again() {
    let (accounts, relayer) = (rig(&[]), rig(&[]));
    let mut set = settings(&accounts.server.url);
    set.relayer = relayer.server.url.clone();
    let service = HttpAccountService::new(&set, 16602, OWNER_KEY, NOTICES_KEY)
        .unwrap()
        .with_limits(quick_limits())
        .unwrap();
    let kept = tokio::time::timeout(Duration::from_millis(600), service.keep_ready()).await;
    assert!(kept.is_err(), "it goes on for as long as the process does");
    for (whose, rig) in [("accounts", &accounts), ("relayer", &relayer)] {
        let asked = count(rig, "GET", "/healthz");
        assert!(asked >= 3, "{whose}: asked {asked} times");
    }
}

#[tokio::test]
async fn from_config_is_none_without_the_settings() {
    let vars = [
        ("ATTESTOR_CHAIN_ID", "16602"),
        ("ATTESTOR_CHAIN_RPC", "https://rpc.test"),
        (
            "ATTESTOR_AGENTIC_ID_ADDR",
            "0x0000000000000000000000000000000000000001",
        ),
        (
            "ATTESTOR_TAPP_REGISTRY_ADDR",
            "0x0000000000000000000000000000000000000002",
        ),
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
    std::env::set_var(
        "ATTESTOR_STORAGE_V2_PAYOUTS",
        "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b",
    );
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

fn shape_body(code: &str) -> String {
    format!(r#"{{"error":{{"code":"{code}","message":"no"}}}}"#)
}

#[derive(Debug, PartialEq)]
enum Said {
    Refused(String),
    Unavailable(String),
}

fn said_of(result: Result<(), AccountError>) -> Said {
    match result {
        Err(AccountError::Refused { code, .. }) => Said::Refused(code),
        Err(AccountError::Unavailable { why, .. }) => Said::Unavailable(why),
        other => panic!("expected an error, got {other:?}"),
    }
}

fn answer_matrix() -> Vec<(&'static str, u16, String)> {
    let long_code = "l".repeat(65);
    let edge_code = "e".repeat(64);
    let mut rows = Vec::new();
    for status in [400u16, 403, 404, 409, 422, 429] {
        rows.push(("the services own shape", status, shape_body("later_no")));
        rows.push(("a code of one character", status, shape_body("x")));
        rows.push(("a code of 64 characters", status, shape_body(&edge_code)));
        rows.push((
            "a page of something in between",
            status,
            "<html>Just a moment...</html>".to_string(),
        ));
        rows.push(("an empty body", status, String::new()));
        rows.push((
            "json of another shape",
            status,
            r#"{"error":{"message":"no code"}}"#.to_string(),
        ));
        rows.push(("a code of 65 characters", status, shape_body(&long_code)));
        rows.push(("a code with a space", status, shape_body("no not")));
    }
    rows
}

fn matrix_said(variant: &str, status: u16, email: bool) -> Said {
    let code = match variant {
        "the services own shape" => Some("later_no".to_string()),
        "a code of one character" => Some("x".to_string()),
        "a code of 64 characters" => Some("e".repeat(64)),
        _ => None,
    };
    match code {
        Some(code) if email || status != 429 => Said::Refused(code),
        _ => Said::Unavailable(format!("status {status}")),
    }
}

async fn run_matrix(
    name: &str,
    route: (&'static str, &'static str),
    email: bool,
    call: impl Fn(&HttpAccountService) -> futures::future::BoxFuture<'_, Result<(), AccountError>>,
) {
    for (variant, status, body) in answer_matrix() {
        let rig = rig(&[((route.0, route.1), vec![(status, body)])]);
        let service = service(&rig);
        let result = call(&service).await;
        let expected = matrix_said(variant, status, email);
        assert_eq!(said_of(result), expected, "{name} / {variant} / {status}");
    }
}

#[tokio::test]
async fn only_the_services_own_shape_is_a_refusal_for_an_ordinary_call() {
    run_matrix("ordinary", ("GET", "/v1/me"), false, |service| {
        Box::pin(async move { service.inner.notices_ready().await.map(|_| ()) })
    })
    .await;
}

#[tokio::test]
async fn only_the_services_own_shape_is_a_refusal_for_an_e_mail_call() {
    run_matrix(
        "e-mail",
        ("POST", "/v1/me/logins/email/start"),
        true,
        |service| Box::pin(async move { service.inner.send_notices_code(MAIL).await }),
    )
    .await;
}

#[tokio::test]
async fn nothing_the_sign_in_is_told_is_an_answer_to_the_call_nonce_end() {
    for (variant, status, body) in answer_matrix() {
        let rig = rig(&[(("POST", "/v1/auth/wallet/nonce"), vec![(status, body)])]);
        let service = service(&rig);
        let result = service.inner.notices_ready().await.map(|_| ());
        assert_eq!(
            said_of(result),
            matrix_said_of_sign_in(variant, status),
            "sign-in nonce / {variant} / {status}"
        );
    }
}

#[tokio::test]
async fn nothing_the_sign_in_is_told_is_an_answer_to_the_call_verify_end() {
    for (variant, status, body) in answer_matrix() {
        let rig = rig(&[(("POST", "/v1/auth/wallet/verify"), vec![(status, body)])]);
        let service = service(&rig);
        let result = service.inner.notices_ready().await.map(|_| ());
        assert_eq!(
            said_of(result),
            matrix_said_of_sign_in(variant, status),
            "sign-in verify / {variant} / {status}"
        );
    }
}

fn matrix_said_of_sign_in(variant: &str, status: u16) -> Said {
    let shape = [
        "the services own shape",
        "a code of one character",
        "a code of 64 characters",
    ]
    .contains(&variant);
    if shape && status != 429 {
        return Said::Unavailable("our own sign-in is refused".into());
    }
    Said::Unavailable(format!("status {status}"))
}

#[tokio::test]
async fn a_refused_sign_in_is_no_answer_to_the_call() {
    let rig = rig(&[(
        ("POST", "/v1/auth/wallet/verify"),
        vec![(401, DEAD_SESSION.into())],
    )]);
    let service = service(&rig);
    let result = service.inner.send_notices_code(MAIL).await;
    match result {
        Err(AccountError::Unavailable { op, why }) => {
            assert_eq!(
                (op, why.as_str()),
                ("send_notices_code", "our own sign-in is refused")
            );
        }
        other => panic!("expected our own trouble, got {other:?}"),
    }
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
    let again = service.inner.send_notices_code(MAIL).await;
    assert!(matches!(again, Err(AccountError::Unavailable { .. })));
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 1);
}

#[tokio::test]
async fn take_card_takes_a_page_in_between_for_our_own_trouble() {
    let now = unix_now();
    let offered = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "offered", 0, now + 3600)
    );
    for (status, body) in [
        (403u16, "<html>Just a moment...</html>".to_string()),
        (409, String::new()),
        (429, String::new()),
    ] {
        let rig = rig(&[
            (
                ("GET", "/v1/accounts/*/sponsorships"),
                vec![(200, offered.clone())],
            ),
            (("POST", "/v1/sponsorships/*/accept"), vec![(status, body)]),
        ]);
        let service = service(&rig);
        let result = service.inner.take_card(ORG_ID, CARD_ID).await;
        assert_eq!(
            said_of(result.map(|_| ())),
            Said::Unavailable(format!("status {status}")),
            "{status}"
        );
    }
}

const DEAD_SESSION: &str = r#"{"error":{"code":"invalid_credential","message":"expired"}}"#;

#[tokio::test]
async fn a_session_refused_twice_is_our_own_trouble() {
    let rig = rig(&[(("GET", "/v1/me"), vec![(401, DEAD_SESSION.into())])]);
    let service = service(&rig);
    let result = service.inner.notices_ready().await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "our own session is refused"
    ));
    assert_eq!(count(&rig, "GET", "/v1/me"), 2);
    assert_eq!(count(&rig, "POST", "/v1/auth/wallet/verify"), 2);
}

#[tokio::test]
async fn take_card_with_our_own_session_refused_twice_is_our_own_trouble() {
    let now = unix_now();
    let offered = format!(
        r#"{{"sponsorships":[{}]}}"#,
        sponsorship(CARD_ID, ORG_ID, r#"["storage"]"#, "offered", 0, now + 3600)
    );
    let rig = rig(&[
        (("GET", "/v1/accounts/*/sponsorships"), vec![(200, offered)]),
        (
            ("POST", "/v1/sponsorships/*/accept"),
            vec![(401, DEAD_SESSION.into())],
        ),
    ]);
    let service = service(&rig);
    let result = service.inner.take_card(ORG_ID, CARD_ID).await;
    assert!(matches!(
        result,
        Err(AccountError::Unavailable { why, .. }) if why == "our own session is refused"
    ));
}

#[tokio::test]
async fn a_refused_session_of_one_user_stops_no_call_of_the_other() {
    let rig = rig(&[
        (("GET", "/v1/me"), vec![(401, DEAD_SESSION.into())]),
        (
            ("GET", "/v1/accounts"),
            vec![(200, r#"{"accounts":[]}"#.into())],
        ),
    ]);
    let service = service(&rig);
    let notices = service.inner.notices_ready().await;
    assert!(matches!(notices, Err(AccountError::Unavailable { .. })));
    let owner = service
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
    assert!(owner.is_ok());
    let notices_again = service.inner.notices_ready().await;
    assert!(matches!(
        notices_again,
        Err(AccountError::Unavailable { .. })
    ));
    let owner_again = service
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
    assert!(owner_again.is_ok());
}

#[tokio::test]
async fn forty_calls_with_a_refused_session_make_one_sign_in_and_say_unavailable() {
    let rig = rig(&[(("GET", "/v1/me"), vec![(401, DEAD_SESSION.into())])]);
    let service = Arc::new(service(&rig));
    service.inner.users[1].sessions.put(session::Session {
        token: "session-dead".into(),
        expires_at: unix_now() + 7 * 86400,
    });
    let mut calls = Vec::new();
    for _ in 0..40 {
        let one = service.clone();
        calls.push(tokio::spawn(async move { one.inner.notices_ready().await }));
    }
    for call in calls {
        let said = call.await.unwrap();
        assert!(
            matches!(said, Err(AccountError::Unavailable { .. })),
            "every call says unavailable, got {said:?}"
        );
    }
    let sign_ins = count(&rig, "POST", "/v1/auth/wallet/verify");
    assert!(
        (1..=2).contains(&sign_ins),
        "one sign-in for the whole pass, got {sign_ins}"
    );
}

const OLD_KEY_ID: &str = "01a2aca3-60a1-74e2-8a1b-1f0e2d3c4d01";
const OLD_KEY_ADDRESS: &str = "0x2100000000000000000000000000000000000001";
const SECOND_OLD_KEY_ID: &str = "01a2aca3-60a2-74e2-8a1b-1f0e2d3c4d02";
const SECOND_OLD_KEY_ADDRESS: &str = "0x2100000000000000000000000000000000000002";
const THIRD_OLD_KEY_ID: &str = "01a2aca3-60a3-74e2-8a1b-1f0e2d3c4d03";
const THIRD_OLD_KEY_ADDRESS: &str = "0x2100000000000000000000000000000000000003";
const OTHER_PRINCIPAL: &str = "01a2aca3-62bb-74e2-8a1b-1f0e2d3c4d0b";
const OTHER_PRINCIPAL_KEY_ID: &str = "01a2aca3-62bc-74e2-8a1b-1f0e2d3c4d0c";
const OTHER_PRINCIPAL_KEY_ADDRESS: &str = "0x6200000000000000000000000000000000000001";

fn key_entry(id: &str, address: &str, principal: &str, expires_at: i64) -> String {
    format!(
        r#"{{"id":"{id}","address":"{address}","principal_id":"{principal}","expires_at":{expires_at}}}"#
    )
}

fn own_key_entry() -> String {
    key_entry(
        KEY_ID,
        &format!("{:#x}", session::address_of(&[0x42; 32])),
        SERVICE_ID,
        0,
    )
}

fn keys_list(entries: &[String]) -> String {
    format!(r#"{{"keys":[{}]}}"#, entries.join(","))
}

fn deletes(rig: &Rig) -> Vec<String> {
    rig.server
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path.clone())
        .collect()
}

#[tokio::test]
async fn an_own_key_revokes_one_other_key_of_the_same_principal() {
    let mut routes = add_key_routes();
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(
            200,
            keys_list(&[
                own_key_entry(),
                key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
            ]),
        )],
    ));
    routes.push((("DELETE", "/v1/keys/*"), vec![(204, String::new())]));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.key_id, KEY_ID);
    assert_eq!(
        deletes(&rig),
        vec![format!("/v1/keys/{OLD_KEY_ID}")],
        "the seller's key is revoked before the answer"
    );
}

#[tokio::test]
async fn an_own_key_revokes_three_other_keys_of_the_same_principal() {
    let mut routes = add_key_routes();
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(
            200,
            keys_list(&[
                key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
                key_entry(SECOND_OLD_KEY_ID, SECOND_OLD_KEY_ADDRESS, SERVICE_ID, 0),
                key_entry(THIRD_OLD_KEY_ID, THIRD_OLD_KEY_ADDRESS, SERVICE_ID, 0),
                own_key_entry(),
            ]),
        )],
    ));
    routes.push((("DELETE", "/v1/keys/*"), vec![(204, String::new())]));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.key_id, KEY_ID);
    let mut gone = deletes(&rig);
    gone.sort();
    let mut wanted = vec![
        format!("/v1/keys/{OLD_KEY_ID}"),
        format!("/v1/keys/{SECOND_OLD_KEY_ID}"),
        format!("/v1/keys/{THIRD_OLD_KEY_ID}"),
    ];
    wanted.sort();
    assert_eq!(gone, wanted);
}

#[tokio::test]
async fn only_keys_of_the_same_principal_are_revoked() {
    let mut routes = add_key_routes();
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(
            200,
            keys_list(&[
                own_key_entry(),
                key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
                key_entry(
                    OTHER_PRINCIPAL_KEY_ID,
                    OTHER_PRINCIPAL_KEY_ADDRESS,
                    OTHER_PRINCIPAL,
                    1800784714,
                ),
            ]),
        )],
    ));
    routes.push((("DELETE", "/v1/keys/*"), vec![(204, String::new())]));
    let rig = rig(&routes);
    let service = service(&rig);
    service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(
        deletes(&rig),
        vec![format!("/v1/keys/{OLD_KEY_ID}")],
        "the guest of another agent keeps its key"
    );
}

#[tokio::test]
async fn a_guests_key_touches_no_other_key() {
    let mut routes = add_key_routes();
    routes.push((
        ("POST", "/v1/accounts/*/keys"),
        vec![(
            201,
            key_answer(
                &format!("{:#x}", session::address_of(&[0x42; 32])),
                SERVICE_ID,
                1800784714,
            ),
        )],
    ));
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(
            200,
            keys_list(&[key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0)]),
        )],
    ));
    routes.push((("DELETE", "/v1/keys/*"), vec![(204, String::new())]));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&guest_key()).await.unwrap();
    assert_eq!(added.expires_at, Some(1800784714));
    assert_eq!(count_prefix(&rig, "GET", "/v1/accounts/"), 1);
    assert_eq!(deletes(&rig), Vec::<String>::new());
}

#[tokio::test]
async fn a_key_that_is_gone_already_is_fine() {
    let mut routes = add_key_routes();
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(
            200,
            keys_list(&[
                own_key_entry(),
                key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
            ]),
        )],
    ));
    routes.push((
        ("DELETE", "/v1/keys/*"),
        vec![(
            404,
            r#"{"error":{"code":"not_found","message":"gone already"}}"#.into(),
        )],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.key_id, KEY_ID);
    assert_eq!(deletes(&rig), vec![format!("/v1/keys/{OLD_KEY_ID}")]);
}

#[tokio::test]
async fn a_revoke_without_an_answer_is_unavailable_and_the_second_try_ends_well() {
    let cut_once = Arc::new(AtomicUsize::new(0));
    let list = keys_list(&[
        own_key_entry(),
        key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
    ]);
    let mut map: HashMap<String, std::collections::VecDeque<(u16, String)>> = HashMap::new();
    for ((method, path), answers) in add_key_routes() {
        map.insert(format!("{method} {path}"), answers.clone().into());
    }
    map.insert(
        "POST /v1/accounts/*/keys".to_string(),
        vec![
            (201, own_key_entry()),
            (
                409,
                r#"{"error":{"code":"key_taken","message":"taken"}}"#.to_string(),
            ),
        ]
        .into(),
    );
    map.insert(
        "GET /v1/accounts/*/keys".to_string(),
        vec![(200, list.clone()), (200, list)].into(),
    );
    map.insert(
        "DELETE /v1/keys/*".to_string(),
        vec![(204, String::new())].into(),
    );
    let rig = rig_with(Arc::new(Fake {
        routes: Mutex::new(map),
        over: Some(Box::new(move |recorded: &Recorded| {
            if recorded.method == "DELETE" && cut_once.fetch_add(1, Ordering::SeqCst) == 0 {
                return Some(Reaction::Cut);
            }
            None
        })),
        verifies: AtomicUsize::new(0),
    }));
    let service = service(&rig);
    let first = service.inner.add_key(&registered_key()).await;
    assert!(
        matches!(first, Err(AccountError::Unavailable { .. })),
        "{first:?}"
    );
    let second = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(second.key_id, KEY_ID);
    assert_eq!(second.address, session::address_of(&[0x42; 32]));
    assert_eq!(deletes(&rig).len(), 2);
}

// The former owner's key goes on spending from the account until it is revoked: whoever may not revoke it
// hears that, not that all is well.
#[tokio::test]
async fn a_revoke_that_is_refused_is_never_a_success() {
    for (status, code) in [(403, "forbidden"), (409, "key_conflict"), (422, "never_seen")] {
        let mut routes = add_key_routes();
        routes.push((
            ("GET", "/v1/accounts/*/keys"),
            vec![(
                200,
                keys_list(&[
                    own_key_entry(),
                    key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
                ]),
            )],
        ));
        routes.push((
            ("DELETE", "/v1/keys/*"),
            vec![(
                status,
                format!(r#"{{"error":{{"code":"{code}","message":"no"}}}}"#),
            )],
        ));
        let rig = rig(&routes);
        let service = service(&rig);
        let answer = service.inner.add_key(&registered_key()).await;
        assert!(
            matches!(answer, Err(AccountError::Unavailable { .. })),
            "{code}: {answer:?}"
        );
        assert_eq!(deletes(&rig).len(), 1, "{code}");
    }
}

#[tokio::test]
async fn the_list_is_read_once_in_the_case_of_key_taken() {
    let mut routes = add_key_routes();
    routes.push((
        ("POST", "/v1/accounts/*/keys"),
        vec![(
            409,
            r#"{"error":{"code":"key_taken","message":"taken"}}"#.into(),
        )],
    ));
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(
            200,
            keys_list(&[
                own_key_entry(),
                key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
            ]),
        )],
    ));
    routes.push((("DELETE", "/v1/keys/*"), vec![(204, String::new())]));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.key_id, KEY_ID);
    assert_eq!(
        count(&rig, "GET", &format!("/v1/accounts/{ORG_ID}/keys")),
        1
    );
    assert_eq!(deletes(&rig), vec![format!("/v1/keys/{OLD_KEY_ID}")]);
}

#[tokio::test]
async fn an_own_key_that_is_alone_makes_one_call_more_and_no_other() {
    let mut routes = add_key_routes();
    routes.push((
        ("GET", "/v1/accounts/*/keys"),
        vec![(200, keys_list(&[own_key_entry()]))],
    ));
    let rig = rig(&routes);
    let service = service(&rig);
    let added = service.inner.add_key(&registered_key()).await.unwrap();
    assert_eq!(added.key_id, KEY_ID);
    assert_eq!(
        count(&rig, "GET", &format!("/v1/accounts/{ORG_ID}/keys")),
        1
    );
    assert_eq!(deletes(&rig), Vec::<String>::new());
}

#[tokio::test]
async fn two_add_keys_at_once_end_with_the_same_key_and_the_old_one_gone() {
    let list = keys_list(&[
        own_key_entry(),
        key_entry(OLD_KEY_ID, OLD_KEY_ADDRESS, SERVICE_ID, 0),
    ]);
    let mut map: HashMap<String, std::collections::VecDeque<(u16, String)>> = HashMap::new();
    for ((method, path), answers) in add_key_routes() {
        map.insert(format!("{method} {path}"), answers.clone().into());
    }
    map.insert(
        "POST /v1/accounts/*/keys".to_string(),
        vec![
            (201, own_key_entry()),
            (
                409,
                r#"{"error":{"code":"key_taken","message":"taken"}}"#.to_string(),
            ),
        ]
        .into(),
    );
    map.insert(
        "GET /v1/accounts/*/keys".to_string(),
        vec![(200, list)].into(),
    );
    map.insert(
        "DELETE /v1/keys/*".to_string(),
        vec![(204, String::new())].into(),
    );
    let rig = rig_with(Arc::new(Fake {
        routes: Mutex::new(map),
        over: None,
        verifies: AtomicUsize::new(0),
    }));
    let service = Arc::new(service(&rig));
    let mut calls = Vec::new();
    for _ in 0..2 {
        let one = service.clone();
        calls.push(tokio::spawn(async move {
            one.inner.add_key(&registered_key()).await
        }));
    }
    for call in calls {
        let added = call.await.unwrap().unwrap();
        assert_eq!(added.key_id, KEY_ID);
        assert_eq!(added.address, session::address_of(&[0x42; 32]));
    }
    assert!(
        deletes(&rig)
            .iter()
            .any(|path| path == &format!("/v1/keys/{OLD_KEY_ID}")),
        "the old key is revoked whatever order the two arrive in"
    );
}

#[tokio::test]
async fn a_list_that_cannot_be_read_makes_the_whole_call_unavailable() {
    let mut routes = add_key_routes();
    routes.push((("GET", "/v1/accounts/*/keys"), vec![(500, String::new())]));
    let rig = rig(&routes);
    let service = service(&rig);
    let result = service.inner.add_key(&registered_key()).await;
    assert!(
        matches!(result, Err(AccountError::Unavailable { .. })),
        "{result:?}"
    );
}
