//! POST /merge/keys — a clone's sealed asks for its source's current data
//! keys before an upstream merge (docs/clone-merge.md).
//!
//! A clone already holds the keys of the roles its source had at clone time
//! (each role keeps one data key across versions). A role the source added
//! later has a key the clone lacks; this route hands the clone every current
//! source key, re-sealed to the clone's agentSeal, so a merge can decrypt the
//! source's versions.
//!
//! Gate: CloneGate `mergeAllowed(clone)` read live — the same verdict the
//! clone's sealed checks before it pulls. The caller proves it is the clone's
//! sealed with an agentSeal signature (`auth::merge`) from the runtime the
//! attestor holds current for the clone (`status::current_runtime`); the keys
//! come back sealed to that agentSeal, so only the clone's sealed can open
//! them. Only the roles a merge takes are handed out.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Bytes;
use attestor_shared::{
    auth::merge::verify_merge_keys_request,
    auth::status::binding_hash,
    commits::version_of,
    data_key, AgentId, IntelligentData, MergeKeyEntry,
    MergeKeysRequest, MergeKeysResponse,
};
use axum::extract::State;
use axum::Json;
use chrono::Utc;

pub async fn handle_keys(
    State(state): State<AppState>,
    Json(req): Json<MergeKeysRequest>,
) -> ApiResult<Json<MergeKeysResponse>> {
    let clone = state
        .deployments
        .get(req.seal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown seal_id"))?;
    verify_merge_keys_request(
        &req,
        clone.agent_seal_addr,
        Utc::now().timestamp(),
        state.crypto.as_ref(),
    )
    .map_err(|e| ApiError::unauthorized(format!("agent_seal_signature: {e}")))?;
    // Every container ever spawned for the seal holds its agentSeal key:
    // only the runtime current for the clone's owner gets keys.
    match super::status::current_runtime(&state, &clone).await? {
        super::status::RuntimeCheck::Current => {}
        super::status::RuntimeCheck::NoSandbox => {
            return Err(ApiError::forbidden(
                "no sandbox on record for this seal: not the clone's current runtime",
            ))
        }
        super::status::RuntimeCheck::RevokedBoot => {
            return Err(ApiError::forbidden("the clone's boot was revoked"))
        }
    }
    let may_read = match req.status_binding.as_deref() {
        None => false,
        Some(token) => {
            let current = state
                .deployments
                .status_token_is_current(req.seal_id, binding_hash(token))
                .await?;
            if !current {
                return Err(ApiError::forbidden(
                    "another boot of the clone is the current one",
                ));
            }
            true
        }
    };
    let clone_agent_id = clone
        .agent_id
        .ok_or_else(|| ApiError::bad_request("clone is not minted yet"))?;

    let (source_agent_id, allowed) = state
        .chain
        .merge_allowed(clone_agent_id)
        .await
        .map_err(|e| ApiError::unavailable(format!("mergeAllowed: {e}")))?;
    if source_agent_id.is_zero() {
        return Err(ApiError::bad_request("agent has no recorded clone source"));
    }
    if !allowed {
        return Err(ApiError::forbidden(
            "merge not allowed: the source owner's clone policy does not include this clone's owner",
        ));
    }

    let source = state
        .deployments
        .get_by_agent_id(source_agent_id)
        .await?
        .ok_or_else(|| {
            ApiError::not_found("the clone's source is not an agent of this attestor")
        })?;
    let (idatas, sealed) = match req.block {
        None => {
            let current = current_version(&state, source_agent_id).await?;
            state.deployments.note_source_version(req.seal_id, version_of(&current.0)).await?;
            current
        }
        // LEGACY(ecies-data-key)
        Some(block) => past_version(&state, clone_agent_id, source_agent_id, block).await?,
    };
    if idatas.len() != sealed.len() {
        return Err(ApiError::internal(format!(
            "source iData/sealedKeys length mismatch ({} vs {})",
            idatas.len(),
            sealed.len()
        )));
    }

    let source_kp = state.crypto.derive_agent_seal(source.seal_id).await?;
    let clone_kp = state.crypto.derive_agent_seal(req.seal_id).await?;
    if clone_kp.address != clone.agent_seal_addr {
        return Err(ApiError::internal("clone agentSeal derivation mismatch"));
    }
    // Only the roles a merge takes; the framework and legacy config roles
    // (which can hold the source owner's settings) stay out.
    let (idatas, sealed): (Vec<_>, Vec<_>) = idatas
        .into_iter()
        .zip(sealed)
        .filter(|(d, _)| is_merged_role(&d.description))
        .unzip();
    let resealed = data_key::reseal(
        state.crypto.as_ref(),
        (source.seal_id, &source_kp),
        (req.seal_id, &clone_kp),
        &sealed,
    )
    .await
    .map_err(|e| ApiError::internal(format!("re-seal the source keys: {e}")))?;
    let entries: Vec<_> = idatas
        .into_iter()
        .zip(resealed)
        .map(|(d, sealed_key)| MergeKeyEntry {
            data_description: d.description,
            data_hash: d.data_hash,
            sealed_key,
        })
        .collect();
    // What the clone needs to read the source's files: what it merged from
    // and may therefore read. It goes to the boot that has said which one it
    // is. A refusal keeps the source's keys back too.
    let asked = match may_read {
        true => state.storage.for_merge(source.seal_id, req.seal_id).await,
        false => Ok(None),
    };
    let read = match asked {
        Ok(access) => match access {
            None => None,
            Some(access) => {
                let told = serde_json::to_vec(&access)
                    .map_err(|e| ApiError::internal(format!("serialize the read access: {e}")))?;
                Some(Bytes::from(
                    state
                        .crypto
                        .ecies_encrypt(&told, &clone_kp.pub_key)
                        .map_err(|e| {
                            ApiError::internal(format!("seal the read access: {e}"))
                        })?,
                ))
            }
        },
        Err(error) => {
            return Err(super::storage::refused(error));
        }
    };
    tracing::info!(
        clone = %clone_agent_id,
        source = %source_agent_id,
        entries = entries.len(),
        "merge keys: source keys re-sealed to the clone"
    );
    Ok(Json(MergeKeysResponse {
        source_agent_id,
        entries,
        encrypted_read: read,
    }))
}

/// The source's current iData and sealed keys, paired by index.
async fn current_version(
    state: &AppState,
    source_agent_id: AgentId,
) -> ApiResult<(Vec<IntelligentData>, Vec<Bytes>)> {
    // The source's iData and keys as one version. They are two reads, paired
    // by index: a commit between them could pair one role's description
    // with another role's key. So the iData is read again after the keys,
    // and the pair is kept only when both iData reads agree.
    let mut reads = 0;
    loop {
        reads += 1;
        let before = state
            .chain
            .intelligent_datas_of(source_agent_id)
            .await
            .map_err(|e| ApiError::unavailable(format!("intelligent_datas_of: {e}")))?;
        let sealed = state
            .chain
            .sealed_keys_of(source_agent_id)
            .await
            .map_err(|e| ApiError::unavailable(format!("sealed_keys_of: {e}")))?;
        let after = state
            .chain
            .intelligent_datas_of(source_agent_id)
            .await
            .map_err(|e| ApiError::unavailable(format!("intelligent_datas_of: {e}")))?;
        let same = before.len() == after.len()
            && before
                .iter()
                .zip(&after)
                .all(|(a, b)| a.data_hash == b.data_hash && a.description == b.description);
        if same {
            return Ok((after, sealed));
        }
        if reads >= MERGE_KEYS_READS {
            return Err(ApiError::unavailable(
                "the source agent committed while its keys were read; try again",
            ));
        }
    }
}

/// LEGACY(ecies-data-key): the source's iData and sealed keys as of `block`, the block the
/// clone's upstream record names. A source that moved to new data keys no longer has on chain
/// the keys of the version the clone last merged, which the clone needs as its base.
///
/// Only for a block at which the clone existed and could merge: it had these keys then. A clone
/// minted after the move never did, and does not get them now.
async fn past_version(
    state: &AppState,
    clone_agent_id: AgentId,
    source_agent_id: AgentId,
    block: u64,
) -> ApiResult<(Vec<IntelligentData>, Vec<Bytes>)> {
    let (source_then, allowed_then) = state
        .chain
        .merge_allowed_at(clone_agent_id, block)
        .await
        .map_err(|e| ApiError::unavailable(format!("mergeAllowed at block {block}: {e}")))?;
    if source_then != source_agent_id || !allowed_then {
        return Err(ApiError::forbidden(format!(
            "the clone could not merge its source at block {block}"
        )));
    }
    state
        .chain
        .idata_and_keys_at(source_agent_id, block)
        .await
        .map_err(|e| ApiError::unavailable(format!("source iData at block {block}: {e}")))
}

/// How many times /merge/keys reads the source's iData and keys when the
/// source commits between the reads.
const MERGE_KEYS_READS: usize = 3;

/// The roles an upstream merge takes. A copy of sealed `merge.TrackedRoles`
/// (the SDK's `MERGED_ROLES` is another): change all of them together. sealed needs a key for every tracked role the
/// source holds; one missing here fails every merge of a source holding it
/// ("the attestor gave no key for … <role>").
const MERGED_ROLES: [&str; 4] = ["APPEND_SYSTEM.md", "skills/", "memory/", "memory-public/"];

fn is_merged_role(description: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(description)
        .ok()
        .and_then(|v| v.get("role").and_then(|r| r.as_str()).map(str::to_owned))
        .is_some_and(|role| MERGED_ROLES.contains(&role.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{B256, U256};
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::auth::merge::canonical_message;
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::hybrid_kem;
    use attestor_shared::mocks::{
        deployment_fixture, InMemoryDeploymentRepo, InMemoryEventBus, InMemoryIdempotencyStore,
        InMemoryJobQueue, MockChain, MockSandbox,
    };
    use attestor_shared::{AgentSealKeyPair, CryptoModule};
    use axum::http::StatusCode;
    use std::sync::Arc;

    const SOURCE_SEAL: B256 = B256::repeat_byte(0xaa);
    const CLONE_SEAL: B256 = B256::repeat_byte(0xbb);
    const DATA_KEY: [u8; 32] = [0x9u8; 32];

    struct Setup {
        state: AppState,
        chain: Arc<MockChain>,
        deployments: Arc<InMemoryDeploymentRepo>,
        clone_kp: AgentSealKeyPair,
    }

    const BOOT: &str = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0";
    const FORMER_BOOT: &str = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";

    /// Source agent 5 (one iData entry whose key is DATA_KEY) and its clone,
    /// agent 6.
    async fn setup() -> Setup {
        let crypto = Arc::new(RealCrypto::new_for_test([0u8; 32]));
        let chain = Arc::new(MockChain::new());
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        let source_kp = crypto.derive_agent_seal(SOURCE_SEAL).await.unwrap();
        let clone_kp = crypto.derive_agent_seal(CLONE_SEAL).await.unwrap();

        let mut source = deployment_fixture(SOURCE_SEAL);
        source.agent_seal_addr = source_kp.address;
        source.agent_id = Some(U256::from(5u64));
        deployments.seed(source);
        let mut clone = deployment_fixture(CLONE_SEAL);
        clone.agent_seal_addr = clone_kp.address;
        clone.agent_id = Some(U256::from(6u64));
        clone.sandbox_id = Some("sbx-clone".into());
        deployments.seed(clone);
        deployments
            .status_bindings
            .lock()
            .unwrap()
            .insert(CLONE_SEAL, binding_hash(BOOT));

        let sealed = crypto.ecies_encrypt(&DATA_KEY, &source_kp.pub_key).unwrap();
        chain.seed_idata(
            vec![
                IntelligentData {
                    description: r#"{"role":"skills/"}"#.into(),
                    data_hash: B256::repeat_byte(0x33),
                },
                IntelligentData {
                    description: r#"{"role":"config.yaml"}"#.into(),
                    data_hash: B256::repeat_byte(0x44),
                },
            ],
            vec![Bytes::from(sealed.clone()), Bytes::from(sealed)],
        );

        let state = AppState {
            providers: Arc::new(
                attestor_shared::provider_registry::MemoryProviderRegistry::default(),
            ),
            cfg: super::super::clone::tests::test_config(),
            crypto,
            chain: chain.clone(),
            sandbox: Arc::new(MockSandbox),
            deployments: deployments.clone(),
            credentials: attestor_shared::credentials_repo::in_memory(),
            notify: None,
            idempotency: Arc::new(InMemoryIdempotencyStore::new()),
            jobs: Arc::new(InMemoryJobQueue::new()),
            events: Arc::new(InMemoryEventBus::new()),
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            ways: attestor_shared::mocks::deposit_only(),
            sandbox_grantee: None,
            storage: Arc::new(attestor_shared::agent_storage::NoStorage),
            commits: attestor_shared::commits::InMemoryCommitStore::new(),
            first_data: attestor_shared::first_data::InMemoryFirstData::new(),
        };
        Setup {
            state,
            chain,
            deployments,
            clone_kp,
        }
    }

    fn request(signer_priv: &[u8; 32]) -> MergeKeysRequest {
        let signer = PrivateKeySigner::from_slice(signer_priv).unwrap();
        let mut req = MergeKeysRequest {
            seal_id: CLONE_SEAL,
            timestamp: Utc::now().timestamp(),
            agent_seal_signature: Bytes::new(),
            block: None,
            status_binding: None,
        };
        let digest = alloy::primitives::keccak256(canonical_message(&req).as_bytes());
        req.agent_seal_signature =
            Bytes::from(signer.sign_hash_sync(&digest).unwrap().as_bytes().to_vec());
        req
    }

    fn of_boot(s: &Setup, boot: &str) -> MergeKeysRequest {
        MergeKeysRequest {
            status_binding: Some(boot.into()),
            ..request(&s.clone_kp.priv_key)
        }
    }

    async fn call(s: &Setup, req: MergeKeysRequest) -> ApiResult<Json<MergeKeysResponse>> {
        handle_keys(State(s.state.clone()), Json(req)).await
    }

    #[tokio::test]
    async fn allowed_clone_gets_the_source_keys_sealed_to_it() {
        let s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));

        let Json(resp) = call(&s, request(&s.clone_kp.priv_key)).await.unwrap();
        assert_eq!(resp.source_agent_id, U256::from(5u64));
        assert_eq!(resp.entries.len(), 1, "config roles are not handed out");
        let theirs = attestor_shared::ChainClient::intelligent_datas_of(s.chain.as_ref(), U256::from(5u64)).await;
        let theirs = version_of(&theirs.unwrap());
        assert!(s.deployments.source_versions.lock().unwrap()[&CLONE_SEAL].contains(&theirs), "it stays for the clone");
        assert_eq!(resp.entries[0].data_description, r#"{"role":"skills/"}"#);
        assert_eq!(resp.entries[0].data_hash, B256::repeat_byte(0x33));
        let key = s
            .state
            .crypto
            .ecies_decrypt(&resp.entries[0].sealed_key, &s.clone_kp.priv_key)
            .unwrap();
        assert_eq!(
            key,
            DATA_KEY.to_vec(),
            "the clone's seal opens the source key"
        );
    }

    #[tokio::test]
    async fn a_hybrid_source_key_reaches_the_clone_hybrid() {
        let s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let crypto = s.state.crypto.clone();
        let source_kp = crypto.derive_agent_seal(SOURCE_SEAL).await.unwrap();
        let sealed = data_key::seal(crypto.as_ref(), SOURCE_SEAL, &source_kp, &DATA_KEY)
            .await
            .unwrap();
        s.chain.seed_idata(
            vec![IntelligentData {
                description: r#"{"role":"skills/"}"#.into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![sealed],
        );
        let Json(resp) = call(&s, request(&s.clone_kp.priv_key)).await.unwrap();
        let kem = hybrid_kem::agent_kem_key(&crypto.derive_pq_root(CLONE_SEAL).await.unwrap());
        assert_eq!(
            hybrid_kem::open(
                &s.clone_kp.priv_key,
                &kem,
                hybrid_kem::CONTEXT_DATA_KEY,
                &resp.entries[0].sealed_key
            )
            .unwrap(),
            DATA_KEY
        );
    }

    #[tokio::test]
    async fn the_keys_from_before_the_source_moved_go_to_a_clone_that_could_merge_then() {
        let s = setup().await;
        let five = U256::from(5u64);
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((five, true));
        let source_kp = s.state.crypto.derive_agent_seal(SOURCE_SEAL).await.unwrap();
        let old = s
            .state
            .crypto
            .ecies_encrypt(&[0x7u8; 32], &source_kp.pub_key)
            .unwrap();
        let datas = vec![
            IntelligentData {
                description: r#"{"role":"skills/"}"#.into(),
                data_hash: B256::repeat_byte(0x11),
            },
            IntelligentData {
                description: r#"{"role":"config.yaml"}"#.into(),
                data_hash: B256::repeat_byte(0x12),
            },
        ];
        let keys = vec![Bytes::from(old.clone()), Bytes::from(old)];
        for (block, verdict) in [
            (90, (U256::ZERO, false)), // before the clone was minted
            (95, (five, false)),       // the policy said no then
            (97, (U256::from(9u64), true)),
            (100, (five, true)),
        ] {
            let past = (verdict, datas.clone(), keys.clone());
            s.chain.past.lock().unwrap().insert(block, past);
        }
        let at = |block| {
            let mut req = request(&s.clone_kp.priv_key);
            req.block = Some(block);
            call(&s, req)
        };

        let Json(resp) = at(100).await.unwrap();
        assert_eq!(resp.entries.len(), 1, "config roles are not handed out");
        assert_eq!(resp.entries[0].data_hash, B256::repeat_byte(0x11));
        let key = s
            .state
            .crypto
            .ecies_decrypt(&resp.entries[0].sealed_key, &s.clone_kp.priv_key)
            .unwrap();
        assert_eq!(key, vec![0x7u8; 32]);
        assert!(s.deployments.source_versions.lock().unwrap().is_empty());

        for block in [90, 95, 97] {
            assert_eq!(at(block).await.unwrap_err().status, StatusCode::FORBIDDEN);
        }
        // A node without the state of that block.
        let e = at(50).await.unwrap_err();
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
        // Allowed then, not now.
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((five, false));
        assert_eq!(at(100).await.unwrap_err().status, StatusCode::FORBIDDEN);
    }

    fn merge_access() -> attestor_shared::agent_storage::StorageAccess {
        attestor_shared::agent_storage::StorageAccess {
            version: 1,
            relayer: "https://storage.test".into(),
            chain_id: 1,
            payouts: "0xcc1C3838D7E0DD987780fff7f28EAC7c70C5489b".into(),
            write: None,
            read: vec![attestor_shared::agent_storage::ReadKey {
                account: "01a2aca3-50b1-7315-952e-6da267aba852".into(),
                key: alloy::primitives::B256::with_last_byte(2),
            }],
            files: vec![],
        }
    }

    fn storage_state(
        s: &mut Setup,
        access: Option<attestor_shared::agent_storage::StorageAccess>,
    ) -> Arc<attestor_shared::agent_storage::mocks::MockAgentStorage> {
        let storage = attestor_shared::agent_storage::mocks::MockAgentStorage::new();
        *storage.merge.lock().unwrap() = access;
        let mut state = s.state.clone();
        state.storage = storage.clone();
        s.state = state;
        storage
    }

    #[tokio::test]
    async fn the_clone_opens_the_sources_read_with_its_own_seal() {
        let mut s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let access = merge_access();
        let storage = storage_state(&mut s, Some(access.clone()));
        let Json(resp) = call(&s, of_boot(&s, BOOT)).await.unwrap();
        let bytes = resp.encrypted_read.expect("the clone is told how to read the source");
        let opened = s
            .state
            .crypto
            .ecies_decrypt(&bytes, &s.clone_kp.priv_key)
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&opened).unwrap(),
            serde_json::to_value(&access).unwrap(),
            "the clone's seal opens the field and finds exactly what the stand-in gave"
        );
        assert!(
            matches!(
                storage.calls().as_slice(),
                [attestor_shared::agent_storage::mocks::StorageCall::ForMerge {
                    source: SOURCE_SEAL,
                    reader: CLONE_SEAL,
                }]
            ),
            "{:?}",
            storage.calls()
        );
    }

    #[tokio::test]
    async fn the_read_goes_to_the_clone_even_when_the_entries_keys_are_hybrid() {
        let mut s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let crypto = s.state.crypto.clone();
        let source_kp = crypto.derive_agent_seal(SOURCE_SEAL).await.unwrap();
        let sealed = data_key::seal(crypto.as_ref(), SOURCE_SEAL, &source_kp, &DATA_KEY)
            .await
            .unwrap();
        s.chain.seed_idata(
            vec![IntelligentData {
                description: r#"{"role":"skills/"}"#.into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![sealed],
        );
        storage_state(&mut s, Some(merge_access()));
        let Json(resp) = call(&s, of_boot(&s, BOOT)).await.unwrap();
        let bytes = resp.encrypted_read.expect("hybrid entries still tell how to read");
        s.state
            .crypto
            .ecies_decrypt(&bytes, &s.clone_kp.priv_key)
            .unwrap();
        assert!(
            hybrid_kem::open(
                &s.clone_kp.priv_key,
                &hybrid_kem::agent_kem_key(&s.state.crypto.derive_pq_root(CLONE_SEAL).await.unwrap()),
                hybrid_kem::CONTEXT_DATA_KEY,
                &resp.entries[0].sealed_key
            )
            .unwrap()
                == DATA_KEY,
            "the entries go the hybrid way, the read field the ECIES way"
        );
    }

    #[tokio::test]
    async fn nothing_read_is_said_when_the_source_stores_as_before() {
        let mut s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        storage_state(&mut s, None);
        let Json(resp) = call(&s, of_boot(&s, BOOT)).await.unwrap();
        assert_eq!(resp.encrypted_read, None);
    }

    #[tokio::test]
    async fn an_unavailable_read_keeps_the_source_keys_too() {
        let mut s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let storage = storage_state(&mut s, Some(merge_access()));
        storage.refuse("for_merge", attestor_shared::agent_storage::StorageError::Unavailable("not at the moment".into()));
        let err = call(&s, of_boot(&s, BOOT)).await.unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE, "{}", err.message);
        assert_eq!(err.code, "storage_unavailable", "{}", err.message);
        assert!(
            serde_json::to_string(&err.details).unwrap().find("entries").is_none(),
            "no key of the source went out: {err:?}"
        );
    }

    #[tokio::test]
    async fn a_refused_merge_never_asks_for_a_read() {
        let mut s = setup().await;
        let storage = storage_state(&mut s, Some(merge_access()));
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), false));
        let e = call(&s, of_boot(&s, BOOT)).await.unwrap_err();
        assert_eq!(e.status, StatusCode::FORBIDDEN);
        assert!(storage.calls().is_empty(), "{:?}", storage.calls());
    }

    #[tokio::test]
    async fn the_read_field_survives_a_blocked_request_too() {
        let mut s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let access = merge_access();
        let storage = storage_state(&mut s, Some(access));
        let mut at_100 = of_boot(&s, BOOT);
        at_100.block = Some(100);
        let source_kp = s
            .state
            .crypto
            .derive_agent_seal(SOURCE_SEAL)
            .await
            .unwrap();
        let old = s
            .state
            .crypto
            .ecies_encrypt(&[0x7u8; 32], &source_kp.pub_key)
            .unwrap();
        s.chain.past.lock().unwrap().insert(
            100,
            ((
                U256::from(5u64),
                true
            ), vec![IntelligentData {
                description: r#"{"role":"skills/"}"#.into(),
                data_hash: B256::repeat_byte(0x11),
            }], vec![Bytes::from(old)]),
        );
        let Json(resp) = call(&s, at_100).await.unwrap();
        assert!(resp.encrypted_read.is_some(), "a merge from a past block reads the same storage");
        assert_eq!(storage.calls().len(), 1);
    }

    #[tokio::test]
    async fn a_boot_that_is_not_the_current_one_gets_nothing() {
        let mut s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let storage = storage_state(&mut s, Some(merge_access()));
        for boot in [FORMER_BOOT, "no token", ""] {
            let e = call(&s, of_boot(&s, boot)).await.unwrap_err();
            assert_eq!(e.status, StatusCode::FORBIDDEN, "{boot:?}: {}", e.message);
        }
        s.deployments.status_bindings.lock().unwrap().clear();
        let e = call(&s, of_boot(&s, BOOT)).await.unwrap_err();
        assert_eq!(e.status, StatusCode::FORBIDDEN, "no boot is bound");
        assert!(storage.calls().is_empty(), "{:?}", storage.calls());
    }

    #[tokio::test]
    async fn a_sealed_that_names_no_boot_gets_the_keys_as_before_and_no_read() {
        let mut s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let storage = storage_state(&mut s, Some(merge_access()));
        let Json(resp) = call(&s, request(&s.clone_kp.priv_key)).await.unwrap();
        assert_eq!(resp.entries.len(), 1);
        assert_eq!(resp.encrypted_read, None);
        assert!(storage.calls().is_empty(), "{:?}", storage.calls());
    }

    #[tokio::test]
    async fn a_source_commit_between_the_reads_is_read_again() {
        // The source commits right after its keys are read: the first pair
        // of reads does not agree and is dropped, the next one is used.
        let s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let source_kp = s.state.crypto.derive_agent_seal(SOURCE_SEAL).await.unwrap();
        let moved = s
            .state
            .crypto
            .ecies_encrypt(&[0x7u8; 32], &source_kp.pub_key)
            .unwrap();
        *s.chain.sealed_keys_read_moves_source.lock().unwrap() = Some((
            vec![IntelligentData {
                description: r#"{"role":"skills/"}"#.into(),
                data_hash: B256::repeat_byte(0x55),
            }],
            vec![Bytes::from(moved)],
        ));
        let Json(resp) = call(&s, request(&s.clone_kp.priv_key)).await.unwrap();
        assert_eq!(resp.entries.len(), 1);
        assert_eq!(
            resp.entries[0].data_hash,
            B256::repeat_byte(0x55),
            "the version after the commit"
        );
        let key = s
            .state
            .crypto
            .ecies_decrypt(&resp.entries[0].sealed_key, &s.clone_kp.priv_key)
            .unwrap();
        assert_eq!(key, vec![0x7u8; 32], "its own key, not the one read before");
    }

    #[tokio::test]
    async fn refused_when_the_policy_says_no_or_there_is_no_source() {
        let s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), false));
        let e = call(&s, request(&s.clone_kp.priv_key)).await.unwrap_err();
        assert_eq!(e.status, StatusCode::FORBIDDEN);

        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::ZERO, false));
        let e = call(&s, request(&s.clone_kp.priv_key)).await.unwrap_err();
        assert_eq!(e.status, StatusCode::BAD_REQUEST);

        *s.chain.clone_gate.merge_verdict.lock().unwrap() = None; // the read fails
        let e = call(&s, request(&s.clone_kp.priv_key)).await.unwrap_err();
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn refused_unless_the_clone_seal_signed() {
        let s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));
        let other = [0x77u8; 32];
        let e = call(&s, request(&other)).await.unwrap_err();
        assert_eq!(e.status, StatusCode::UNAUTHORIZED);

        let mut stale = request(&s.clone_kp.priv_key);
        stale.timestamp -= 3_600;
        let e = call(&s, stale).await.unwrap_err();
        assert_eq!(e.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn refused_to_a_runtime_that_is_not_current() {
        let s = setup().await;
        *s.chain.clone_gate.merge_verdict.lock().unwrap() = Some((U256::from(5u64), true));

        // No sandbox on record: a ghost container signed.
        let mut ghost = s.state.deployments.get(CLONE_SEAL).await.unwrap().unwrap();
        ghost.sandbox_id = None;
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        deployments.seed(s.state.deployments.get(SOURCE_SEAL).await.unwrap().unwrap());
        deployments.seed(ghost);
        let mut state = s.state.clone();
        state.deployments = deployments;
        let e = handle_keys(State(state), Json(request(&s.clone_kp.priv_key)))
            .await
            .unwrap_err();
        assert_eq!(e.status, StatusCode::FORBIDDEN);
    }
}
