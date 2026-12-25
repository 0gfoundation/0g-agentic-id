use super::status::RuntimeCheck;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Bytes;
use attestor_shared::auth::commit::verify_commit_signature;
use attestor_shared::auth::status::{binding_hash, is_status_token};
use attestor_shared::commits::{AgentCommit, BadCommit, Outcome, Submitted};
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;

pub const MOST_BYTES: usize = 8 << 20;
const WAIT: Duration = Duration::from_secs(20);
const LOOK_EVERY: Duration = Duration::from_millis(500);
const RUNNING_RETRY_SECS: i64 = 10;

#[derive(Deserialize)]
pub struct CommitRequest {
    payload: String,
    status_binding: String,
    agent_seal_signature: Bytes,
}

struct Room {
    held: u64,
    max: u64,
}

pub async fn handle(
    State(state): State<AppState>,
    body: Result<Json<CommitRequest>, JsonRejection>,
) -> ApiResult<Response> {
    let Json(req) =
        body.map_err(|e| ApiError::with_code(e.status(), "malformed_commit", e.body_text()))?;
    let commit = AgentCommit::parse(&req.payload).map_err(refused)?;
    let seal_id = commit.seal_id;
    let agent = state
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;
    if !is_status_token(&req.status_binding) {
        return Err(ApiError::bad_request("invalid status token"));
    }
    verify_commit_signature(
        seal_id,
        &req.status_binding,
        &req.payload,
        &req.agent_seal_signature,
        agent.agent_seal_addr,
        state.crypto.as_ref(),
    )
    .map_err(|e| ApiError::unauthorized(format!("agent_seal_signature: {e}")))?;
    let boot = binding_hash(&req.status_binding);
    match super::status::current_runtime(&state, &agent).await? {
        RuntimeCheck::Current
            if state
                .deployments
                .status_token_is_current(seal_id, boot)
                .await? => {}
        _ => return Err(another_boot()),
    }
    if agent.agent_id != Some(commit.agent_id) {
        return Err(ApiError::with_code(
            StatusCode::BAD_REQUEST,
            "malformed_commit",
            "the commit is for another agent",
        ));
    }
    if !state
        .chain
        .attestor_may_update()
        .await
        .map_err(|e| ApiError::unavailable(format!("AgenticID could not be asked: {e}")))?
    {
        return Err(ApiError::with_code(
            StatusCode::CONFLICT,
            "commits_off",
            "this attestor sends no commits; the agent's own wallet does",
        ));
    }
    let room = match room_for(&state, &commit).await? {
        Ok(room) => room,
        Err(full) => return Ok(full),
    };

    let number = match state.commits.submit(&commit, boot, Utc::now()).await? {
        Submitted::Open(number) => number,
        Submitted::Done { number, tx_hash } => {
            return Ok(answer(StatusCode::OK, number, Some(tx_hash), &room))
        }
        Submitted::AnotherOpen(_) => {
            return Ok(later(
                StatusCode::CONFLICT,
                "commit_running",
                "another commit of this agent is under way",
                RUNNING_RETRY_SECS,
            ))
        }
        Submitted::TooSoon { retry_at } => {
            return Ok(later(
                StatusCode::TOO_MANY_REQUESTS,
                "commit_pace",
                "this agent has made many commits; changes are kept together until the next one",
                (retry_at - Utc::now()).num_seconds() + 1,
            ))
        }
        Submitted::NotTheCurrentBoot => return Err(another_boot()),
    };
    let until = tokio::time::Instant::now() + if commit.last { Duration::ZERO } else { WAIT };
    loop {
        match state.commits.outcome(seal_id, number).await? {
            Some(Outcome::Done { tx_hash }) => {
                return Ok(answer(StatusCode::OK, number, Some(tx_hash), &room))
            }
            Some(Outcome::Stale) => {
                return Err(ApiError::with_code(
                    StatusCode::CONFLICT,
                    "stale_commit",
                    "the chain moved on since the agent's entries were read",
                ))
            }
            Some(Outcome::Failed(reason)) => {
                return Err(ApiError::with_code(
                    StatusCode::CONFLICT,
                    "commit_failed",
                    attestor_shared::without_addresses(&reason),
                ))
            }
            None if tokio::time::Instant::now() >= until => {
                return Ok(answer(StatusCode::ACCEPTED, number, None, &room))
            }
            None => tokio::time::sleep(LOOK_EVERY).await,
        }
    }
}

async fn room_for(state: &AppState, commit: &AgentCommit) -> ApiResult<Result<Room, Response>> {
    if commit.files.is_empty() {
        return Ok(Ok(Room { held: 0, max: 0 }));
    }
    let own = state
        .storage
        .own_account(commit.seal_id)
        .await
        .map_err(|e| ApiError::unavailable(e.to_string()))?;
    let Some(own) = own else {
        return Err(refused(BadCommit::Malformed(
            "the commit names files, but the agent has no storage account".into(),
        )));
    };
    if commit.files.iter().any(|f| f.account != own.account) {
        return Err(refused(BadCommit::Malformed(
            "the commit names files in a storage account that is not the agent's own".into(),
        )));
    }
    let held = state.commits.held_bytes(&own.account).await?;
    let after = state
        .commits
        .held_with(&own.account, &commit.files)
        .await?;
    if after > held && after > own.max_bytes {
        let message = format!(
            "the agent's storage account holds {held} bytes, this save makes it {after}, and its card pays for {}",
            own.max_bytes
        );
        return Ok(Err(ApiError::with_code(
            StatusCode::PAYLOAD_TOO_LARGE,
            "storage_full",
            message,
        )
        .with_details(json!({"held_bytes": held, "max_bytes": own.max_bytes}))
        .into_response()));
    }
    Ok(Ok(Room {
        held: after,
        max: own.max_bytes,
    }))
}

fn answer(
    status: StatusCode,
    number: i64,
    tx_hash: Option<Option<alloy::primitives::B256>>,
    room: &Room,
) -> Response {
    let mut body = json!({"commit": number});
    if let Some(tx_hash) = tx_hash {
        body["tx_hash"] = json!(tx_hash);
    }
    if room.max > 0 {
        body["held_bytes"] = json!(room.held);
        body["max_bytes"] = json!(room.max);
    }
    (status, Json(body)).into_response()
}

fn later(status: StatusCode, code: &'static str, message: &str, seconds: i64) -> Response {
    let mut response = ApiError::with_code(status, code, message).into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, seconds.max(1).into());
    response
}

fn refused(bad: BadCommit) -> ApiError {
    let status = match bad {
        BadCommit::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::BAD_REQUEST,
    };
    ApiError::with_code(status, bad.code(), bad.to_string())
}

fn another_boot() -> ApiError {
    ApiError::with_code(
        StatusCode::FORBIDDEN,
        "not_the_current_boot",
        "only the agent's current container may commit",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{keccak256, B256, U256};
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::agent_storage::mocks::MockAgentStorage;
    use attestor_shared::agent_storage::{AgentFile, OwnAccount, StorageError};
    use attestor_shared::auth::commit::canonical_message;
    use attestor_shared::auth::status::{new_status_token, BootAuthorization};
    use attestor_shared::commits::{CommitStore, InMemoryCommitStore};
    use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
    use attestor_shared::{SealId, SentUpdate, StageStatus};
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use tower::util::ServiceExt;

    const SEAL: SealId = B256::repeat_byte(0xaa);

    struct World {
        state: AppState,
        chain: Arc<MockChain>,
        repo: Arc<InMemoryDeploymentRepo>,
        commits: Arc<InMemoryCommitStore>,
        storage: Arc<MockAgentStorage>,
        seal: PrivateKeySigner,
        token: String,
    }

    fn world() -> World {
        let (chain, repo) = (Arc::new(MockChain::new()), Arc::new(InMemoryDeploymentRepo::new()));
        let (commits, storage) = (InMemoryCommitStore::new(), MockAgentStorage::new());
        let seal = PrivateKeySigner::random();
        let mut d = deployment_fixture(SEAL);
        d.agent_seal_addr = seal.address();
        d.agent_id = Some(U256::from(42));
        d.sandbox_id = Some("sb-1".into());
        d.container_stage = StageStatus::Confirmed { at: Utc::now() };
        repo.seed(d);
        let token = new_status_token();
        repo.status_bindings
            .lock()
            .unwrap()
            .insert(SEAL, binding_hash(&token));
        chain.updates.allowed.store(true, Ordering::SeqCst);
        *storage.own.lock().unwrap() = Some(OwnAccount {
            account: "own".into(),
            max_bytes: 100,
        });
        let mut state = crate::state::state_for_tests();
        state.chain = chain.clone();
        state.deployments = repo.clone();
        state.commits = commits.clone();
        state.storage = storage.clone();
        World {
            state,
            chain,
            repo,
            commits,
            storage,
            seal,
            token,
        }
    }

    fn payload(name: &str, files: &[(&str, &str, u64)]) -> serde_json::Value {
        json!({
            "v": 1, "seal_id": SEAL, "agent_id": "42", "base": B256::ZERO,
            "entries": [{"description": "{\"role\":\"p\"}", "hash": keccak256(name.as_bytes())}],
            "sealed_keys": ["0xaa"],
            "files": files.iter().map(|(account, f, size)| json!({"account": account, "hash": keccak256(f.as_bytes()), "size": size})).collect::<Vec<_>>(),
        })
    }

    struct Said {
        status: StatusCode,
        retry_after: Option<String>,
        body: serde_json::Value,
    }

    impl Said {
        fn code(&self) -> &str {
            self.body["error"]["code"].as_str().unwrap_or("")
        }
    }

    impl World {
        fn request(&self, payload: &str, token: &str, key: &PrivateKeySigner) -> serde_json::Value {
            let digest = keccak256(canonical_message(SEAL, token, payload).as_bytes());
            let signature = Bytes::from(key.sign_hash_sync(&digest).unwrap().as_bytes().to_vec());
            json!({"payload": payload, "status_binding": token, "agent_seal_signature": signature})
        }

        async fn post(&self, body: serde_json::Value) -> Said {
            let response = super::super::router(self.state.clone())
                .oneshot(
                    Request::post("/agent/commit")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let retry_after = response
                .headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string());
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            Said {
                status,
                retry_after,
                body: serde_json::from_slice(&bytes).unwrap_or_default(),
            }
        }

        async fn hand_in(&self, payload: serde_json::Value) -> Said {
            self.post(self.request(&payload.to_string(), &self.token, &self.seal))
                .await
        }

        async fn settle(&self, outcome: Outcome) {
            let open = self.commits.claim("w", Utc::now()).await.unwrap().unwrap();
            self.commits
                .settle(SEAL, open.number, "w", &outcome, Utc::now())
                .await
                .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn taken_waited_for_and_answered() {
        let w = world();
        let said = w.hand_in(payload("a", &[("own", "f", 60)])).await;
        assert_eq!((said.status, &said.body), (StatusCode::ACCEPTED, &json!({"commit": 1, "held_bytes": 60, "max_bytes": 100})));
        let tx = B256::repeat_byte(7);
        let later = tokio::spawn({
            let commits = w.commits.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let open = commits.claim("w", Utc::now()).await.unwrap().unwrap();
                let done = Outcome::Done { tx_hash: Some(tx) };
                commits.settle(SEAL, open.number, "w", &done, Utc::now()).await.unwrap();
            }
        });
        let said = w.hand_in(payload("a", &[("own", "f", 60)])).await;
        later.await.unwrap();
        assert_eq!((said.status, &said.body), (StatusCode::OK, &json!({"commit": 1, "tx_hash": tx, "held_bytes": 60, "max_bytes": 100})));
        let again = w.hand_in(payload("a", &[("own", "f", 60)])).await;
        assert_eq!((again.status, again.body), (StatusCode::OK, said.body));
    }

    #[tokio::test(start_paused = true)]
    async fn what_became_of_it() {
        for (outcome, status, code) in [
            (Outcome::Stale, StatusCode::CONFLICT, "stale_commit"),
            (
                Outcome::Failed("http://10.1.2.3:8545 refused".into()),
                StatusCode::CONFLICT,
                "commit_failed",
            ),
        ] {
            let w = world();
            let commits = w.commits.clone();
            let settled = outcome.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let open = commits.claim("w", Utc::now()).await.unwrap().unwrap();
                commits.settle(SEAL, open.number, "w", &settled, Utc::now()).await.unwrap();
            });
            let said = w.hand_in(payload("a", &[])).await;
            assert_eq!((said.status, said.code()), (status, code));
            assert!(!said.body.to_string().contains("10.1.2.3"), "{}", said.body);
        }
        let w = world();
        w.hand_in(payload("a", &[])).await;
        w.settle(Outcome::Done { tx_hash: None }).await;
        let said = w.hand_in(payload("a", &[])).await;
        assert_eq!((said.status, said.body), (StatusCode::OK, json!({"commit": 1, "tx_hash": null})));
    }

    #[tokio::test(start_paused = true)]
    async fn later_says_when() {
        let w = world();
        w.hand_in(payload("a", &[])).await;
        let said = w.hand_in(payload("b", &[])).await;
        assert_eq!(
            (said.status, said.code(), said.retry_after.as_deref()),
            (StatusCode::CONFLICT, "commit_running", Some("10"))
        );
        w.settle(Outcome::Stale).await;
        for n in 0..10 {
            let mut p = payload(&format!("n{n}"), &[]);
            p["last"] = json!(true);
            w.hand_in(payload(&format!("n{n}"), &[])).await;
            let open = w.commits.claim("w", Utc::now()).await.unwrap().unwrap();
            w.commits.sent(SEAL, open.number, "w", SentUpdate { tx_hash: B256::ZERO, gas: 1 }, Utc::now()).await.unwrap();
            w.commits
                .settle(SEAL, open.number, "w", &Outcome::Done { tx_hash: None }, Utc::now())
                .await
                .unwrap();
        }
        let said = w.hand_in(payload("c", &[])).await;
        assert_eq!((said.status, said.code()), (StatusCode::TOO_MANY_REQUESTS, "commit_pace"));
        let seconds: i64 = said.retry_after.unwrap().parse().unwrap();
        assert!((400..=421).contains(&seconds), "{seconds}");

        let mut last = payload("c", &[]);
        last["last"] = json!(true);
        let started = tokio::time::Instant::now();
        let said = w.hand_in(last).await;
        assert_eq!(said.status, StatusCode::ACCEPTED);
        assert_eq!(started.elapsed(), Duration::ZERO, "a container that is stopping has no time");
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_agents_current_container() {
        let w = world();
        let text = payload("a", &[]).to_string();
        let stranger = w.post(w.request(&text, &w.token, &PrivateKeySigner::random())).await;
        assert_eq!(stranger.status, StatusCode::UNAUTHORIZED);
        let mut changed = w.request(&text, &w.token, &w.seal);
        changed["payload"] = json!(payload("b", &[]).to_string());
        assert_eq!(w.post(changed).await.status, StatusCode::UNAUTHORIZED);
        let former = w.post(w.request(&text, &new_status_token(), &w.seal)).await;
        assert_eq!((former.status, former.code()), (StatusCode::FORBIDDEN, "not_the_current_boot"));
        let nonsense = w.post(w.request(&text, "tok", &w.seal)).await;
        assert_eq!(nonsense.status, StatusCode::BAD_REQUEST);

        w.repo.boot_authorizations.lock().unwrap().insert(
            SEAL,
            BootAuthorization {
                generation: 1,
                ticket_hash: [9; 32],
                ticket_issued_at: None,
                enabled: true,
                started_at: 1,
                owner: Some(alloy::primitives::Address::repeat_byte(5)),
                sandbox_id: Some("sb-1".into()),
                container_pubkey: None,
                operator: None,
                operator_version: None,
            },
        );
        assert_eq!(w.hand_in(payload("a", &[])).await.status, StatusCode::FORBIDDEN, "sold meanwhile");
        w.repo.boot_authorizations.lock().unwrap().clear();
        let mut d = attestor_shared::DeploymentRepo::get(w.repo.as_ref(), SEAL).await.unwrap().unwrap();
        d.sandbox_id = None;
        w.repo.seed(d);
        assert_eq!(w.hand_in(payload("a", &[])).await.status, StatusCode::FORBIDDEN);
        assert!(!w.commits.is_open(SEAL).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_refused_before_anything_is_kept() {
        let w = world();
        let mut p = payload("a", &[]);
        p["agent_id"] = json!("43");
        let said = w.hand_in(p).await;
        assert_eq!((said.status, said.code()), (StatusCode::BAD_REQUEST, "malformed_commit"));
        let mut p = payload("a", &[]);
        p.as_object_mut().unwrap().remove("files");
        let said = w.hand_in(p).await;
        assert_eq!((said.status, said.code()), (StatusCode::BAD_REQUEST, "files_missing"));
        let mut p = payload("a", &[]);
        p["entries"][0]["description"] = json!("x".repeat(9000));
        let said = w.hand_in(p).await;
        assert_eq!((said.status, said.code()), (StatusCode::PAYLOAD_TOO_LARGE, "commit_too_large"));
        assert_eq!(w.post(json!({"payload": 1})).await.code(), "malformed_commit");
        let mut p = payload("a", &[]);
        p["seal_id"] = json!(B256::repeat_byte(1));
        assert_eq!(w.hand_in(p).await.status, StatusCode::NOT_FOUND);

        w.chain.updates.allowed.store(false, Ordering::SeqCst);
        let said = w.hand_in(payload("a", &[])).await;
        assert_eq!((said.status, said.code()), (StatusCode::CONFLICT, "commits_off"));
        w.chain.updates.unreadable.store(true, Ordering::SeqCst);
        assert_eq!(w.hand_in(payload("a", &[])).await.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!w.commits.is_open(SEAL).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_list_of_files_is_not_too_much_for_the_door() {
        let w = world();
        let account = "3b9f6c1e-0000-4000-8000-000000000001";
        *w.storage.own.lock().unwrap() = Some(OwnAccount {
            account: account.into(),
            max_bytes: u64::MAX,
        });
        let files: Vec<_> = (0..attestor_shared::commits::MAX_FILES)
            .map(|n| json!({"account": account, "hash": keccak256(n.to_string()), "size": 1}))
            .collect();
        let mut p = payload("a", &[]);
        p["files"] = json!(files);
        assert!(p.to_string().len() > 2 << 20, "larger than what the other routes take");
        assert_eq!(w.hand_in(p).await.status, StatusCode::ACCEPTED);
    }

    #[tokio::test(start_paused = true)]
    async fn the_card_pays_for_so_much() {
        let w = world();
        let elsewhere = w.hand_in(payload("a", &[("own", "f", 1), ("the source's", "g", 1)])).await;
        assert_eq!((elsewhere.status, elsewhere.code()), (StatusCode::BAD_REQUEST, "malformed_commit"));

        w.hand_in(payload("a", &[("own", "f", 60), ("own", "g", 40)])).await;
        w.settle(Outcome::Done { tx_hash: None }).await;
        let full = w.hand_in(payload("b", &[("own", "f", 60), ("own", "h", 1)])).await;
        assert_eq!((full.status, full.code()), (StatusCode::PAYLOAD_TOO_LARGE, "storage_full"));
        assert_eq!((&full.body["held_bytes"], &full.body["max_bytes"]), (&json!(100), &json!(100)));
        assert!(!w.commits.is_open(SEAL).await.unwrap());

        w.storage.own.lock().unwrap().as_mut().unwrap().max_bytes = 50;
        let less = w.hand_in(payload("b", &[("own", "f", 60)])).await;
        assert_eq!((less.status, &less.body["held_bytes"]), (StatusCode::ACCEPTED, &json!(100)), "what adds nothing is taken");
        w.settle(Outcome::Done { tx_hash: None }).await;

        *w.storage.own.lock().unwrap() = None;
        let nowhere = w.hand_in(payload("c", &[("own", "f", 60)])).await;
        assert_eq!((nowhere.status, nowhere.code()), (StatusCode::BAD_REQUEST, "malformed_commit"));
        w.storage.refuse("own_account", StorageError::Unavailable("not now".into()));
        assert_eq!(w.hand_in(payload("c", &[("own", "f", 60)])).await.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(w.hand_in(payload("c", &[])).await.status, StatusCode::ACCEPTED, "v1 asks nobody");
        assert_eq!(
            w.commits.held_with("own", &[AgentFile { account: "own".into(), hash: B256::ZERO, size: 1 }]).await.unwrap(),
            101
        );
    }
}
