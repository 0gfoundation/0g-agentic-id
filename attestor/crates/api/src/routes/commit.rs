use super::status::RuntimeCheck;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::{Address, Bytes};
use attestor_shared::agent_storage::AgentFile;
use attestor_shared::auth::commit::verify_commit_signature;
use attestor_shared::auth::status::{binding_hash, is_status_token};
use attestor_shared::commits::{
    AgentCommit, BadCommit, BootSeen, Handed, Outcome, Question, Submitted, MOST_FILES_HELD,
};
use attestor_shared::Deployment;
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;

pub const MOST_BYTES: usize = 8 << 20;
const WAIT: Duration = Duration::from_secs(20);
const LOOK_EVERY: Duration = Duration::from_millis(500);
const RUNNING_RETRY_SECS: i64 = 10;
const FULL: &str = "storage refused: full";

#[derive(Deserialize)]
pub struct CommitRequest {
    payload: String,
    status_binding: String,
    agent_seal_signature: Bytes,
}

struct Room {
    account: String,
    held: u64,
    max: u64,
}

pub async fn handle(
    State(state): State<AppState>,
    body: Result<Json<CommitRequest>, JsonRejection>,
) -> ApiResult<Response> {
    let Json(req) =
        body.map_err(|e| ApiError::with_code(e.status(), "malformed_commit", e.body_text()))?;
    let handed = Handed::parse(&req.payload).map_err(refused)?;
    let seal_id = handed.seal_id();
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
    let owner = owner_of_the_boot(&state, &agent, boot, handed.last()).await?;
    if agent.agent_id != Some(handed.agent_id()) {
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
    match handed {
        Handed::Question(question) => ask(&state, &agent, &question, boot).await,
        Handed::Commit(commit) => take(&state, &agent, &commit, boot, owner).await,
    }
}

async fn owner_of_the_boot(
    state: &AppState,
    agent: &Deployment,
    boot: [u8; 32],
    last: bool,
) -> ApiResult<Address> {
    if agent.agent_id.is_none() {
        return Err(another_boot());
    }
    let owner = attestor_shared::auth::operator::live_owner(state.chain.as_ref(), agent)
        .await
        .map_err(|e| ApiError::unavailable(format!("AgenticID could not be asked: {e}")))?;
    if state
        .deployments
        .status_token_is_current(agent.seal_id, boot)
        .await?
    {
        match super::status::current_runtime(state, agent).await {
            Ok(RuntimeCheck::Current) => return Ok(owner),
            Err(e) if e.status != StatusCode::FORBIDDEN => return Err(e),
            _ => {}
        }
    }
    let same_owner = state
        .deployments
        .boot_authorization(agent.seal_id)
        .await?
        .is_some_and(|auth| auth.owner == Some(owner));
    if last
        && same_owner
        && state.commits.boot(agent.seal_id, boot).await? == BootSeen::JustClosed
    {
        return Ok(owner);
    }
    Err(another_boot())
}

async fn ask(
    state: &AppState,
    agent: &Deployment,
    question: &Question,
    boot: [u8; 32],
) -> ApiResult<Response> {
    if question.last && (question.over.is_some() || question.left.is_some()) {
        state
            .commits
            .leave_word(question.seal_id, boot, question.left.as_deref())
            .await?;
    }
    if let Some(word) = &question.over {
        state.commits.no_more(question.seal_id, boot, word).await?;
    }
    let now = Utc::now();
    let standing = state
        .commits
        .standing(question.seal_id, boot, question.last, now)
        .await?;
    if standing.open.is_some() {
        return Ok(running());
    }
    let mut body = json!({
        "next_in": standing.retry_at.map_or(0, |at| seconds_until(at, now)),
        "block": standing.block,
    });
    if standing.under_way {
        body["open"] = json!(true);
    }
    if let Some(room) = room_of(state, agent).await? {
        body["held_bytes"] = json!(room.held);
        body["max_bytes"] = json!(room.max);
    }
    Ok((StatusCode::OK, Json(body)).into_response())
}

async fn take(
    state: &AppState,
    agent: &Deployment,
    commit: &AgentCommit,
    boot: [u8; 32],
    owner: Address,
) -> ApiResult<Response> {
    let seal_id = commit.seal_id;
    let room = if state.commits.has_open(commit).await? {
        None
    } else {
        there_is_such_a_block(state, commit.block).await?;
        match room_for(state, agent, commit).await? {
            Ok(room) => room,
            Err(refusal) => {
                let standing = state
                    .commits
                    .standing(seal_id, boot, commit.last, Utc::now())
                    .await?;
                return Ok(if standing.open.is_some() { running() } else { refusal });
            }
        }
    };
    let number = match state.commits.submit(commit, boot, owner, Utc::now()).await? {
        Submitted::Open(number) => number,
        Submitted::AnotherOpen(_) => return Ok(running()),
        Submitted::TooSoon { retry_at } => {
            return Ok(later(
                StatusCode::TOO_MANY_REQUESTS,
                "commit_pace",
                "this agent has made many commits; changes are kept together until the next one",
                seconds_until(retry_at, Utc::now()),
            ))
        }
        Submitted::Gone(files) => {
            let gone: Vec<_> = files.iter().filter(|f| f.gone).map(|f| f.mark).collect();
            let going: Vec<_> = files.iter().filter(|f| !f.gone).map(|f| f.mark.hash).collect();
            return Err(ApiError::with_code(
                StatusCode::CONFLICT,
                "files_gone",
                "files that this save names are deleted: no version had named them for a day",
            )
            .with_details(json!({"gone": gone, "going": going})));
        }
        Submitted::NotTheCurrentBoot => return Err(another_boot()),
    };
    let until = tokio::time::Instant::now() + if commit.last { Duration::ZERO } else { WAIT };
    loop {
        match state.commits.outcome(seal_id, number).await? {
            Some(Outcome::Done { tx_hash, block }) => {
                let mut body = json!({"commit": number, "tx_hash": tx_hash, "block": block});
                tell_room(&mut body, room.as_ref());
                return Ok((StatusCode::OK, Json(body)).into_response());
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
                if !commit.last {
                    tracing::warn!(?seal_id, number, "commit: taken, and nothing has become of it in {} s", WAIT.as_secs());
                }
                let mut body = json!({"commit": number});
                tell_room(&mut body, room.as_ref());
                return Ok((StatusCode::ACCEPTED, Json(body)).into_response());
            }
            None => tokio::time::sleep(LOOK_EVERY).await,
        }
    }
}

async fn there_is_such_a_block(state: &AppState, block: u64) -> ApiResult<()> {
    let head = state
        .chain
        .head()
        .await
        .map_err(|e| ApiError::unavailable(format!("the chain could not be asked: {e}")))?;
    if block <= head.highest_by(Utc::now()) {
        return Ok(());
    }
    Err(ApiError::with_code(
        StatusCode::SERVICE_UNAVAILABLE,
        "chain_behind",
        format!("the save was made from block {block}, and the chain is at {}", head.block),
    ))
}

async fn room_of(state: &AppState, agent: &Deployment) -> ApiResult<Option<Room>> {
    let last_word = agent.container_status.as_ref().and_then(|s| s.reason.as_deref());
    if last_word.is_some_and(|reason| reason.contains(FULL)) {
        state.storage.read_the_card_again(agent.seal_id).await;
    }
    let own = state
        .storage
        .own_account(agent.seal_id)
        .await
        .map_err(|e| ApiError::unavailable(e.to_string()))?;
    let Some(own) = own else { return Ok(None) };
    Ok(Some(Room {
        held: state.commits.held_bytes(&own.account).await?,
        max: own.max_bytes,
        account: own.account,
    }))
}

async fn room_for(
    state: &AppState,
    agent: &Deployment,
    commit: &AgentCommit,
) -> ApiResult<Result<Option<Room>, Response>> {
    let named: Vec<AgentFile> = commit.files.iter().chain(&commit.loose).cloned().collect();
    if named.is_empty() {
        return Ok(Ok(None));
    }
    let Some(own) = room_of(state, agent).await? else {
        return Err(refused(BadCommit::Malformed(
            "the commit names files, but the agent has no storage account".into(),
        )));
    };
    if named.iter().any(|f| f.account != own.account) {
        return Err(refused(BadCommit::Malformed(
            "the commit names files in a storage account that is not the agent's own".into(),
        )));
    }
    if state.commits.files_held(&own.account).await? > MOST_FILES_HELD {
        return Ok(Err(ApiError::with_code(
            StatusCode::PAYLOAD_TOO_LARGE,
            "commit_too_large",
            "the agent's storage account holds more files than one agent may have",
        )
        .into_response()));
    }
    let after = state.commits.held_with(&own.account, &named).await?;
    if after > own.held && after > own.max {
        let message = format!(
            "the agent's storage account holds {} bytes, this save makes it {after}, and its card pays for {}",
            own.held, own.max
        );
        return Ok(Err(ApiError::with_code(
            StatusCode::PAYLOAD_TOO_LARGE,
            "storage_full",
            message,
        )
        .with_details(json!({"held_bytes": own.held, "max_bytes": own.max}))
        .into_response()));
    }
    Ok(Ok(Some(Room { held: after, ..own })))
}

fn tell_room(body: &mut serde_json::Value, room: Option<&Room>) {
    if let Some(room) = room.filter(|r| r.max > 0) {
        body["held_bytes"] = json!(room.held);
        body["max_bytes"] = json!(room.max);
    }
}

fn seconds_until(at: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    (at - now).num_seconds() + 1
}

fn running() -> Response {
    later(
        StatusCode::CONFLICT,
        "commit_running",
        "another commit of this agent is under way",
        RUNNING_RETRY_SECS,
    )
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
    use attestor_shared::agent_storage::mocks::{MockAgentStorage, StorageCall};
    use attestor_shared::agent_storage::{AgentFile, OwnAccount, StorageError};
    use attestor_shared::auth::commit::canonical_message;
    use attestor_shared::auth::status::{new_status_token, BootAuthorization};
    use attestor_shared::commits::{
        did_not_get_on_chain, CommitStore, InMemoryCommitStore, KnownBoot, Loss, OpenCommit,
        ENDED_WITHOUT_A_WORD, LONGEST_LAST_WORD, NOT_SAVED_YET,
    };
    use attestor_shared::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
    use attestor_shared::types::{ContainerReportStatus, ContainerStatus};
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
            self.settle_this(&open, outcome, false).await;
        }

        async fn settle_this(&self, open: &OpenCommit, outcome: Outcome, paid_for: bool) {
            assert!(self
                .commits
                .settle(SEAL, open.number, &open.claim, &outcome, paid_for, Utc::now())
                .await
                .unwrap());
        }

        async fn pay_and_settle(&self) {
            let open = self.commits.claim("w", Utc::now()).await.unwrap().unwrap();
            let update = SentUpdate { tx_hash: B256::ZERO, gas: 1 };
            self.commits.sent(SEAL, open.number, &open.claim, update, Utc::now()).await.unwrap();
            self.settle_this(&open, DONE, true).await;
        }

        async fn ask(&self, last: bool) -> Said {
            self.hand_in(json!({"v": 1, "seal_id": SEAL, "agent_id": "42", "ask": true, "last": last}))
                .await
        }

        async fn says_no_more(&self) -> Said {
            self.says(json!({"stored": {}})).await
        }

        async fn says(&self, over: serde_json::Value) -> Said {
            self.hand_in(json!({"v": 1, "seal_id": SEAL, "agent_id": "42", "ask": true, "last": true, "over": over}))
                .await
        }

        fn end_the_boot(&self, owner: Address) {
            let mine = self.repo.status_bindings.lock().unwrap().remove(&SEAL).unwrap();
            self.commits.know(
                SEAL,
                KnownBoot {
                    closed: Some((mine, Utc::now())),
                    ..KnownBoot::default()
                },
            );
            self.owned_by(owner);
        }

        fn owned_by(&self, owner: Address) {
            self.repo.boot_authorizations.lock().unwrap().insert(
                SEAL,
                BootAuthorization {
                    generation: 1,
                    ticket_hash: [9; 32],
                    ticket_issued_at: None,
                    enabled: true,
                    started_at: 1,
                    owner: Some(owner),
                    sandbox_id: Some("sb-1".into()),
                    container_pubkey: None,
                    operator: None,
                    operator_version: None,
                },
            );
        }

        async fn owner(&self) -> Address {
            attestor_shared::ChainClient::owner_of(self.chain.as_ref(), U256::from(42)).await.unwrap()
        }
    }

    const DONE: Outcome = Outcome::Done { tx_hash: None, block: 5 };

    fn last(mut payload: serde_json::Value) -> serde_json::Value {
        payload["last"] = json!(true);
        payload
    }

    #[tokio::test(start_paused = true)]
    async fn taken_waited_for_and_answered() {
        let w = world();
        let started = tokio::time::Instant::now();
        let said = w.hand_in(payload("a", &[("own", "f", 60)])).await;
        assert_eq!((said.status, &said.body), (StatusCode::ACCEPTED, &json!({"commit": 1, "held_bytes": 60, "max_bytes": 100})));
        assert_eq!(started.elapsed(), WAIT);
        let tx = B256::repeat_byte(7);
        let later = tokio::spawn({
            let commits = w.commits.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let open = commits.claim("w", Utc::now()).await.unwrap().unwrap();
                assert_eq!(open.owner, Address::ZERO);
                let done = Outcome::Done { tx_hash: Some(tx), block: 77 };
                commits.settle(SEAL, open.number, &open.claim, &done, true, Utc::now()).await.unwrap();
            }
        });
        let said = w.hand_in(payload("a", &[("own", "f", 60)])).await;
        later.await.unwrap();
        assert_eq!(
            (said.status, &said.body),
            (StatusCode::OK, &json!({"commit": 1, "tx_hash": tx, "block": 77})),
            "the room is said when it is judged"
        );
        let again = w.hand_in(payload("a", &[("own", "f", 60)])).await;
        assert_eq!((again.status, &again.body["commit"]), (StatusCode::ACCEPTED, &json!(2)), "looked at anew");
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_has_not_heard_of_the_new_agent_refuses_no_save() {
        for reverts in 1..4 {
            let w = world();
            w.repo.by_seal.lock().unwrap().get_mut(&SEAL).unwrap().mint_stage =
                StageStatus::Confirmed { at: attestor_shared::clock::now() };
            w.chain.owner_of_reverts_first.store(reverts, Ordering::SeqCst);
            assert_eq!(w.hand_in(payload("a", &[])).await.status, StatusCode::ACCEPTED);
        }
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
                commits.settle(SEAL, open.number, &open.claim, &settled, false, Utc::now()).await.unwrap();
            });
            let said = w.hand_in(payload("a", &[])).await;
            assert_eq!((said.status, said.code()), (status, code));
            assert!(!said.body.to_string().contains("10.1.2.3"), "{}", said.body);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_save_that_names_deleted_files_is_told_which() {
        let w = world();
        let save = |name: &str, files: &[&str], again: serde_json::Value| {
            let files: Vec<_> = files.iter().map(|f| ("own", *f, 10)).collect();
            let mut payload = payload(name, &files);
            payload["again"] = again;
            payload
        };
        let none = || json!([]);
        for name in ["a", "b", "c", "d", "e", "f", "g"] {
            let files = if name == "a" { vec!["x", "y", "z"] } else { vec!["z"] };
            assert_eq!(w.hand_in(save(name, &files, none())).await.status, StatusCode::ACCEPTED);
            w.settle(DONE).await;
        }
        let newest = AgentCommit::parse(&save("g", &["z"], none()).to_string()).unwrap().version();
        let later = Utc::now() + chrono::Duration::days(2);
        let going = w.commits.choose_what_goes(SEAL, newest, &[], 10, later).await.unwrap();
        assert_eq!(going.len(), 2);
        let [x, y] = ["x", "y"].map(|f| keccak256(f.as_bytes()));
        w.commits.is_gone(SEAL, going.iter().find(|f| f.hash == x).unwrap(), later).await.unwrap();

        let said = w.hand_in(save("a", &["x", "y", "z"], none())).await;
        assert_eq!((said.status, said.code()), (StatusCode::CONFLICT, "files_gone"));
        let gone = json!([{"hash": x, "mark": later.timestamp_micros()}]);
        assert_eq!((&said.body["gone"], &said.body["going"]), (&gone, &json!([y])));
        assert_eq!(w.hand_in(save("a", &["x", "z"], none())).await.body["going"], json!([]));
        for _ in 0..2 {
            assert_eq!(w.hand_in(save("a", &["x", "z"], gone.clone())).await.status, StatusCode::ACCEPTED);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_question_costs_nothing_and_says_what_is_to_be_expected() {
        let w = world();
        let said = w.ask(false).await;
        assert_eq!(
            (said.status, said.body),
            (StatusCode::OK, json!({"next_in": 0, "block": 0, "held_bytes": 0, "max_bytes": 100}))
        );
        assert!(!w.commits.is_open(SEAL).await.unwrap());
        w.hand_in(payload("a", &[("own", "f", 60)])).await;
        let said = w.ask(false).await;
        assert_eq!(
            (said.status, said.code(), said.retry_after.as_deref()),
            (StatusCode::CONFLICT, "commit_running", Some("10"))
        );
        let said = w.ask(true).await;
        assert_eq!((said.status, &said.body["open"]), (StatusCode::OK, &json!(true)), "a last one goes behind it");
        w.settle(Outcome::Done { tx_hash: None, block: 31 }).await;
        let said = w.ask(false).await;
        assert_eq!(said.body, json!({"next_in": 0, "block": 31, "held_bytes": 60, "max_bytes": 100}));
        *w.storage.own.lock().unwrap() = None;
        assert_eq!(w.ask(false).await.body, json!({"next_in": 0, "block": 31}), "nothing on the new storage");
        w.storage.refuse("own_account", StorageError::Unavailable("not now".into()));
        assert_eq!(w.ask(false).await.status, StatusCode::SERVICE_UNAVAILABLE);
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
        let w = world();
        for n in 0..10 {
            assert_eq!(w.ask(false).await.body["next_in"], 0);
            w.hand_in(payload(&format!("n{n}"), &[])).await;
            w.pay_and_settle().await;
        }
        let told = w.ask(false).await.body["next_in"].as_i64().unwrap();
        let said = w.hand_in(payload("c", &[])).await;
        assert_eq!((said.status, said.code()), (StatusCode::TOO_MANY_REQUESTS, "commit_pace"));
        let seconds: i64 = said.retry_after.unwrap().parse().unwrap();
        assert!((400..=421).contains(&seconds), "{seconds}");
        assert!((seconds..=seconds + 1).contains(&told), "{told} {seconds}");
        assert_eq!(w.ask(true).await.body["next_in"], 0);

        let started = tokio::time::Instant::now();
        let said = w.hand_in(last(payload("c", &[]))).await;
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
        let refused = |said: Said| assert_eq!((said.status, said.code()), (StatusCode::FORBIDDEN, "not_the_current_boot"));
        refused(w.post(w.request(&text, &new_status_token(), &w.seal)).await);
        refused(w.post(w.request(&last(payload("a", &[])).to_string(), &new_status_token(), &w.seal)).await);
        let nonsense = w.post(w.request(&text, "tok", &w.seal)).await;
        assert_eq!(nonsense.status, StatusCode::BAD_REQUEST);

        w.owned_by(Address::repeat_byte(5));
        refused(w.hand_in(payload("a", &[])).await);
        refused(w.hand_in(last(payload("a", &[]))).await);
        refused(w.ask(true).await);
        w.repo.boot_authorizations.lock().unwrap().clear();
        let mut d = attestor_shared::DeploymentRepo::get(w.repo.as_ref(), SEAL).await.unwrap().unwrap();
        d.agent_id = None;
        w.repo.seed(d.clone());
        refused(w.hand_in(payload("a", &[])).await);
        d.agent_id = Some(U256::from(42));
        d.sandbox_id = None;
        w.repo.seed(d);
        refused(w.hand_in(payload("a", &[])).await);
        assert!(!w.commits.is_open(SEAL).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_container_that_is_told_to_stop_saves_once_more() {
        let w = world();
        w.hand_in(payload("a", &[])).await;
        w.settle(DONE).await;
        w.end_the_boot(w.owner().await);
        let said = w.hand_in(payload("b", &[])).await;
        assert_eq!((said.status, said.code()), (StatusCode::FORBIDDEN, "not_the_current_boot"));
        assert_eq!(w.ask(false).await.status, StatusCode::FORBIDDEN);
        let said = w.ask(true).await;
        assert_eq!((said.status, &said.body["next_in"]), (StatusCode::OK, &json!(0)));
        assert_eq!(w.hand_in(last(payload("b", &[]))).await.status, StatusCode::ACCEPTED);

        for under_way in [false, true] {
            let w = world();
            w.hand_in(payload("a", &[("own", "f", 60)])).await;
            if under_way {
                w.commits.claim("w", Utc::now()).await.unwrap().unwrap();
            }
            w.end_the_boot(w.owner().await);
            assert_eq!(w.ask(true).await.status, StatusCode::OK);
            let full = w.hand_in(last(payload("b", &[("own", "g", 101)]))).await;
            assert_eq!(full.code(), "storage_full");
            assert_eq!(w.commits.outcome(SEAL, 1).await.unwrap(), None, "one that is refused takes nobody's place");
            let said = w.hand_in(last(payload("b", &[("own", "g", 40)]))).await;
            assert_eq!((said.status, &said.body["commit"]), (StatusCode::ACCEPTED, &json!(2)));
            assert_eq!(w.commits.outcome(SEAL, 1).await.unwrap(), (!under_way).then_some(Outcome::Stale));
            let again = w.hand_in(last(payload("b", &[("own", "g", 40)]))).await;
            assert_eq!((again.status, &again.body["commit"]), (StatusCode::ACCEPTED, &json!(2)));
        }

        for (outcome, status) in [
            (Outcome::Done { tx_hash: None, block: 9 }, StatusCode::OK),
            (Outcome::Stale, StatusCode::CONFLICT),
        ] {
            let w = world();
            assert_eq!(w.hand_in(last(payload("b", &[]))).await.status, StatusCode::ACCEPTED);
            w.settle(outcome).await;
            for _ in 0..2 {
                let again = w.hand_in(last(payload("b", &[]))).await;
                assert_eq!(again.status, status, "it is told what became of it: {}", again.body);
            }
            assert!(!w.commits.is_open(SEAL).await.unwrap(), "and it is no new one");
        }

        let w = world();
        w.end_the_boot(w.owner().await);
        assert_eq!(w.ask(true).await.status, StatusCode::OK);
        let known = || w.commits.known(SEAL).unwrap();
        assert_eq!(known().over, None);
        assert_eq!(w.says_no_more().await.status, StatusCode::OK);
        assert_eq!(known().over, known().closed.map(|(boot, _)| boot));

        let w = world();
        w.end_the_boot(w.owner().await);
        let known = w.commits.known(SEAL).unwrap();
        let ran = known.closed.map(|(boot, _)| (boot, None));
        w.commits.know(SEAL, KnownBoot { ran, ..known });
        let lost = || async { w.commits.lost_before(SEAL, [9; 32]).await.unwrap().unwrap() };
        assert_eq!(lost().await.words, ENDED_WITHOUT_A_WORD);
        let left = json!({"v": 1, "seal_id": SEAL, "agent_id": "42", "ask": true, "last": true, "left": "no_funds"});
        assert_eq!(w.hand_in(left).await.status, StatusCode::OK);
        assert!(lost().await.words.contains("(no_funds)"), "it may be killed before it says more");
        let word = json!({"stored": {"memory/": [keccak256("b")], "skills/": [""]}});
        assert_eq!(w.says(word.clone()).await.status, StatusCode::OK);
        let words = did_not_get_on_chain(NOT_SAVED_YET, false);
        let said = Loss { words, last_word: Some(word) };
        assert_eq!(lost().await, said, "what it could not hand in before it could in the end");
        let too_long = json!({"stored": "x".repeat(LONGEST_LAST_WORD)});
        for (refused, status) in [
            (json!(true), StatusCode::BAD_REQUEST),
            (json!([]), StatusCode::BAD_REQUEST),
            (too_long, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            assert_eq!(w.says(refused).await.status, status);
        }
        assert_eq!(lost().await, said);

        let w = world();
        w.end_the_boot(Address::repeat_byte(5));
        assert_eq!(w.says_no_more().await.status, StatusCode::FORBIDDEN);
        assert_eq!(w.commits.known(SEAL).unwrap().over, None);
        let said = w.hand_in(last(payload("b", &[]))).await;
        assert_eq!((said.status, said.code()), (StatusCode::FORBIDDEN, "not_the_current_boot"), "sold meanwhile");
        let w = world();
        w.end_the_boot(w.owner().await);
        w.repo.boot_authorizations.lock().unwrap().clear();
        assert_eq!(w.hand_in(last(payload("b", &[]))).await.status, StatusCode::FORBIDDEN);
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
        for said in [w.hand_in(payload("a", &[])).await, w.ask(false).await] {
            assert_eq!((said.status, said.code()), (StatusCode::CONFLICT, "commits_off"));
        }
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
        let large = w.post(json!({"payload": "x".repeat(MOST_BYTES + 1)})).await;
        assert_eq!((large.status, large.code()), (StatusCode::PAYLOAD_TOO_LARGE, "malformed_commit"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_card_pays_for_so_much() {
        let w = world();
        let elsewhere = w.hand_in(payload("a", &[("own", "f", 1), ("the source's", "g", 1)])).await;
        assert_eq!((elsewhere.status, elsewhere.code()), (StatusCode::BAD_REQUEST, "malformed_commit"));

        w.hand_in(payload("a", &[("own", "f", 60), ("own", "g", 40)])).await;
        w.settle(DONE).await;
        let full = w.hand_in(payload("b", &[("own", "f", 60), ("own", "h", 1)])).await;
        assert_eq!((full.status, full.code()), (StatusCode::PAYLOAD_TOO_LARGE, "storage_full"));
        assert_eq!((&full.body["held_bytes"], &full.body["max_bytes"]), (&json!(100), &json!(100)));
        assert!(!w.commits.is_open(SEAL).await.unwrap());

        w.storage.own.lock().unwrap().as_mut().unwrap().max_bytes = 50;
        let less = w.hand_in(payload("b", &[("own", "f", 60)])).await;
        assert_eq!((less.status, &less.body["held_bytes"]), (StatusCode::ACCEPTED, &json!(100)), "what adds nothing is taken");
        w.settle(DONE).await;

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

    #[tokio::test(start_paused = true)]
    async fn an_agent_that_was_full_hears_of_a_raised_amount_with_its_next_save() {
        use ContainerReportStatus::{Running, Warning};
        for (said, again) in [
            (None, false),
            (Some((Running, None)), false),
            (Some((Warning, Some("storage refused: sponsor_cap"))), false),
            (Some((Warning, Some("storage refused: full"))), true),
        ] {
            let world_that_said = || async {
                let w = world();
                let mut d = w.state.deployments.get(SEAL).await.unwrap().unwrap();
                d.container_status = said.clone().map(|(level, reason)| ContainerStatus {
                    level,
                    reason: reason.map(Into::into),
                    at: Utc::now(),
                });
                w.repo.seed(d);
                *w.storage.raised_to.lock().unwrap() = Some(1000);
                w
            };
            let asked = |w: &World| {
                let call = StorageCall::ReadTheCardAgain(SEAL);
                w.storage.calls().iter().filter(|c| **c == call).count()
            };
            let w = world_that_said().await;
            let most = if again { 1000 } else { 100 };
            assert_eq!(w.ask(false).await.body["max_bytes"], most, "{said:?}: the question");
            assert_eq!(asked(&w), usize::from(again));

            let w = world_that_said().await;
            let save = w.hand_in(payload("a", &[("own", "f", 101)])).await;
            let status = if again { StatusCode::ACCEPTED } else { StatusCode::PAYLOAD_TOO_LARGE };
            assert_eq!(save.status, status, "{said:?}: the save");
            assert_eq!(asked(&w), usize::from(again));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_was_taken_is_not_refused_for_its_size_later() {
        let w = world();
        w.hand_in(payload("a", &[("own", "f", 60)])).await;
        w.storage.own.lock().unwrap().as_mut().unwrap().max_bytes = 50;
        let same = w.hand_in(payload("a", &[("own", "f", 60)])).await;
        assert_eq!(same.status, StatusCode::ACCEPTED, "it is under way");
        let other = w.hand_in(payload("b", &[("own", "g", 60)])).await;
        assert_eq!(other.code(), "commit_running", "one is under way, whatever the room is");
        w.settle(Outcome::Stale).await;
        let other = w.hand_in(payload("b", &[("own", "g", 60)])).await;
        assert_eq!(other.code(), "storage_full");
    }

    #[tokio::test(start_paused = true)]
    async fn whose_files_it_names_is_looked_at_while_another_one_is_open_too() {
        let w = world();
        assert_eq!(w.hand_in(payload("a", &[("own", "f", 60)])).await.status, StatusCode::ACCEPTED);
        for loose in [false, true] {
            let mut theirs = payload("b", &[("the source's", "g", 1)]);
            if loose {
                theirs["loose"] = theirs["files"].take();
                theirs["files"] = json!([]);
            }
            let said = w.hand_in(theirs).await;
            assert_eq!((said.status, said.code()), (StatusCode::BAD_REQUEST, "malformed_commit"));
        }
        assert_eq!(w.commits.held_bytes("the source's").await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_save_from_a_block_that_nobody_has_seen_is_not_taken() {
        let w = world();
        w.chain.updates.head.store(1000, Ordering::SeqCst);
        for (minutes_behind, block, status) in [
            (0, u64::MAX, StatusCode::SERVICE_UNAVAILABLE),
            (0, 1400, StatusCode::SERVICE_UNAVAILABLE),
            (20, u64::MAX, StatusCode::SERVICE_UNAVAILABLE),
            (20, 14_000, StatusCode::SERVICE_UNAVAILABLE),
            (20, 3_500, StatusCode::ACCEPTED),
        ] {
            let made_at = Utc::now() - chrono::Duration::minutes(minutes_behind);
            *w.chain.updates.head_made_at.lock().unwrap() = Some(made_at);
            let mut p = payload("a", &[]);
            p["block"] = json!(block);
            let said = w.hand_in(p).await;
            assert_eq!(said.status, status, "{block}: {}", said.body);
            let taken = status == StatusCode::ACCEPTED;
            assert!(taken || said.code() == "chain_behind");
            assert_eq!(w.commits.is_open(SEAL).await.unwrap(), taken);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_account_does_not_fill_with_files_for_ever() {
        let w = world();
        w.storage.own.lock().unwrap().as_mut().unwrap().max_bytes = u64::MAX;
        let mut held = 0;
        for round in 0u64.. {
            let files: Vec<_> = (0..attestor_shared::commits::MAX_FILES)
                .map(|n| json!({"account": "own", "hash": keccak256(format!("{round} {n}")), "size": 0}))
                .collect();
            let mut p = payload(&format!("v{round}"), &[]);
            p["files"] = json!(files);
            let said = w.hand_in(p).await;
            if said.status != StatusCode::ACCEPTED {
                assert_eq!((said.status, said.code()), (StatusCode::PAYLOAD_TOO_LARGE, "commit_too_large"));
                break;
            }
            w.settle(Outcome::Stale).await;
            held += files.len() as u64;
        }
        assert!(held > MOST_FILES_HELD && held < 2 * MOST_FILES_HELD, "{held}");
    }

    #[tokio::test(start_paused = true)]
    async fn files_no_version_names_count_too() {
        let w = world();
        let with_loose = |name: &str, account: &str, size: u64| {
            let mut p = payload(name, &[]);
            p["loose"] = json!([{"account": account, "hash": keccak256(name.as_bytes()), "size": size}]);
            p
        };
        let elsewhere = w.hand_in(with_loose("a", "the source's", 1)).await;
        assert_eq!((elsewhere.status, elsewhere.code()), (StatusCode::BAD_REQUEST, "malformed_commit"));
        let full = w.hand_in(with_loose("a", "own", 101)).await;
        assert_eq!((full.status, full.code()), (StatusCode::PAYLOAD_TOO_LARGE, "storage_full"));
        let taken = w.hand_in(with_loose("b", "own", 70)).await;
        assert_eq!((taken.status, &taken.body["held_bytes"]), (StatusCode::ACCEPTED, &json!(70)));
        w.settle(DONE).await;
        assert_eq!(w.ask(false).await.body["held_bytes"], 70);
    }
}
