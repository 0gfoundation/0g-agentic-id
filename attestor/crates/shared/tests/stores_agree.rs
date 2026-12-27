use alloy::primitives::{Address, Bytes, B256};
use attestor_shared::auth::status::BootClaim;
use attestor_shared::mocks::InMemoryDeploymentRepo;
use attestor_shared::repo::{connect, PostgresDeploymentRepo};
use attestor_shared::{
    ContainerRecord, Deployment, DeploymentRepo, IDataArtifact, ProviderInstance, SealId,
    StageStatus, StorageRoot,
};
use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::sync::Arc;

const SB: &str = "sb-x";

fn stage(tag: &str, at: DateTime<Utc>) -> StageStatus {
    match tag {
        "not_started" => StageStatus::NotStarted,
        "submitted" => StageStatus::Submitted { tx_hash: None, at },
        "confirmed" => StageStatus::Confirmed { at },
        "stopped" => StageStatus::Stopped {
            at,
            reason: "seed".into(),
        },
        _ => StageStatus::Failed {
            at,
            reason: "seed".into(),
        },
    }
}

#[derive(Clone, Debug)]
struct Seed {
    storage: &'static str,
    mint: &'static str,
    container: &'static str,
    deadline: bool,
    provisioned: bool,
    evidence: Evidence,
}

#[derive(Clone, Copy, Debug)]
struct Evidence {
    minted: bool,
    reported: bool,
    ciphertext: bool,
}

const EVIDENCE: [Evidence; 5] = [
    Evidence {
        minted: false,
        reported: true,
        ciphertext: true,
    },
    Evidence {
        minted: false,
        reported: false,
        ciphertext: true,
    },
    Evidence {
        minted: true,
        reported: true,
        ciphertext: false,
    },
    Evidence {
        minted: true,
        reported: false,
        ciphertext: false,
    },
    Evidence {
        minted: true,
        reported: false,
        ciphertext: true,
    },
];

fn artifact(ciphertext: bool) -> IDataArtifact {
    IDataArtifact {
        role: "persona".into(),
        description: "{}".into(),
        storage_root: StorageRoot {
            root_hash: B256::repeat_byte(3),
            indexer: "indexer.example".into(),
            size: 32,
        },
        sealed_key: Bytes::from_static(b"sealed"),
        data_hash: B256::repeat_byte(3),
        ciphertext: if ciphertext {
            Bytes::from_static(b"ciphertext")
        } else {
            Bytes::new()
        },
    }
}

struct Pair {
    pool: PgPool,
    pg: Arc<PostgresDeploymentRepo>,
    mem: InMemoryDeploymentRepo,
    seal: SealId,
    t0: DateTime<Utc>,
}

fn record() -> ContainerRecord {
    let key = alloy::signers::k256::ecdsa::SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
    ContainerRecord {
        pubkey: Bytes::from(
            key.verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        ),
        image_hash: B256::repeat_byte(0x11),
        provider: ProviderInstance {
            chain_id: 1,
            registry_address: Address::ZERO,
            app_id: "sandbox".into(),
            registered_at: 1,
            signer: Address::ZERO,
        },
    }
}

async fn claim(repo: &dyn DeploymentRepo, seal: SealId) -> BootClaim {
    let auth = repo.boot_authorization(seal).await.unwrap().unwrap();
    BootClaim {
        generation: auth.generation,
        ticket_hash: auth.ticket_hash,
        boot_id: B256::repeat_byte(0x42),
        started_at: auth.started_at + 1,
    }
}

async fn seed(pool: &PgPool, s: &Seed) -> Pair {
    let pg = PostgresDeploymentRepo::new(pool.clone());
    let mem = InMemoryDeploymentRepo::new();
    let seal = B256::from(rand::random::<[u8; 32]>());
    let t0 = DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap();
    let mut d = attestor_shared::mocks::deployment_fixture(seal);
    d.i_data = vec![artifact(s.evidence.ciphertext)];
    let agent = alloy::primitives::U256::from_be_bytes(seal.0) >> 8;
    d.agent_id = s.evidence.minted.then_some(agent);
    pg.insert(&d).await.unwrap();
    mem.insert(&d).await.unwrap();
    for repo in [pg.as_ref() as &dyn DeploymentRepo, &mem] {
        repo.prepare_status_boot(seal, Some([7u8; 32]), Address::ZERO)
            .await
            .unwrap();
        repo.set_sandbox_id(seal, SB.into(), Some(record().pubkey.to_vec()))
            .await
            .unwrap();
        if s.provisioned {
            let c = claim(repo, seal).await;
            assert!(repo
                .bind_status_boot(seal, &record(), [9u8; 32], None, &c)
                .await
                .unwrap());
        }
    }
    let deadline = s.deadline.then(|| t0 - Duration::minutes(1));
    let mark = t0 - Duration::minutes(31);
    let beat = t0 - Duration::hours(1);
    let warning = serde_json::json!({"level":"warning","reason":"seed warning","at":t0});
    let (st, mi, co) = (
        stage(s.storage, t0),
        stage(s.mint, t0),
        stage(s.container, t0),
    );
    let phase = attestor_shared::derive_phase(&st, &mi, &co);
    sqlx::query("UPDATE deployments SET storage_stage=$2,mint_stage=$3,container_stage=$4,provision_deadline=$5,provision_timeout_reason='resume_not_started',start_seen_at=$6,last_provision_refusal='seed refusal',container_status=$7,last_heartbeat=$8,phase=$9 WHERE seal_id=$1")
        .bind(seal.as_slice())
        .bind(serde_json::to_value(&st).unwrap())
        .bind(serde_json::to_value(&mi).unwrap())
        .bind(serde_json::to_value(&co).unwrap())
        .bind(deadline)
        .bind(mark)
        .bind(&warning)
        .bind(s.evidence.reported.then_some(beat))
        .bind(serde_json::to_value(phase).unwrap().as_str().unwrap().to_string())
        .execute(pool)
        .await
        .unwrap();
    {
        let mut rows = mem.by_seal.lock().unwrap();
        let d = rows.get_mut(&seal).unwrap();
        d.storage_stage = st;
        d.mint_stage = mi;
        d.container_stage = co;
        d.phase = phase;
        d.provision_deadline = deadline;
        d.provision_timeout_reason = Some("resume_not_started".into());
        d.start_seen_at = Some(mark);
        d.last_provision_refusal = Some("seed refusal".into());
        d.container_status = Some(serde_json::from_value(warning).unwrap());
    }
    if s.evidence.reported {
        mem.heartbeats.lock().unwrap().insert(seal, beat);
    } else {
        mem.heartbeats.lock().unwrap().remove(&seal);
    }
    Pair {
        pool: pool.clone(),
        pg,
        mem,
        seal,
        t0,
    }
}

fn reason_of(s: &StageStatus) -> Option<String> {
    match s {
        StageStatus::Stopped { reason, .. } | StageStatus::Failed { reason, .. } => {
            Some(reason.clone())
        }
        _ => None,
    }
}

fn deadline_from(t0: DateTime<Utc>, at: DateTime<Utc>) -> String {
    let first_report = Duration::seconds(attestor_shared::traits::FIRST_REPORT_SECS);
    if (at - t0 - first_report).num_seconds().abs() < 120 {
        return "for the first report".into();
    }
    let provision = Duration::seconds(attestor_shared::traits::PROVISION_SECS);
    if (at - t0 - provision).num_seconds().abs() < 120 {
        return "to provision".into();
    }
    at.timestamp_micros().to_string()
}

async fn snapshot(p: &Pair, repo: &dyn DeploymentRepo) -> BTreeMap<&'static str, String> {
    let d: Deployment = repo.get(p.seal).await.unwrap().unwrap();
    let boot = repo.boot_authorization(p.seal).await.unwrap().unwrap();
    let later = p.t0 + Duration::hours(2);
    let stale = repo
        .stale_running_candidates(later, 900)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.seal_id == p.seal);
    let expired = repo
        .expired_provision_candidates(later)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.seal_id == p.seal);
    let queued = repo
        .pending_operator_teardowns()
        .await
        .unwrap()
        .into_iter()
        .filter(|(s, _)| *s == p.seal)
        .map(|(_, b)| b)
        .collect::<Vec<_>>();
    let mut m = BTreeMap::new();
    m.insert("storage", format!("{}/{:?}", d.storage_stage.state_tag(), reason_of(&d.storage_stage)));
    m.insert("mint", format!("{}/{:?}", d.mint_stage.state_tag(), reason_of(&d.mint_stage)));
    m.insert("container", format!("{}/{:?}", d.container_stage.state_tag(), reason_of(&d.container_stage)));
    m.insert("phase", format!("{:?}", d.phase));
    m.insert("sandbox", format!("{:?}", d.sandbox_id));
    m.insert("deadline", format!("{:?}", d.provision_deadline.map(|t| deadline_from(p.t0, t))));
    m.insert("timeout_reason", format!("{:?}", d.provision_timeout_reason));
    m.insert("mark", format!("{:?}", d.start_seen_at.map(|t| t.timestamp_micros())));
    m.insert("refusal", format!("{:?}", d.last_provision_refusal));
    m.insert("last_error", format!("{:?}", d.last_provision_error));
    m.insert("warning", format!("{:?}", d.container_status.as_ref().map(|c| (c.level.clone(), c.reason.clone()))));
    m.insert("record", d.container_record.is_some().to_string());
    m.insert("boot", format!("{} gen {} sb {:?}", boot.enabled, boot.generation, boot.sandbox_id));
    m.insert("sweep", format!("{:?}", stale.map(|c| (c.sandbox_id, c.can_report, c.start_seen_at.is_some()))));
    m.insert("expired", format!("{:?}", expired.map(|c| (c.sandbox_id, c.timeout_reason, c.start_seen_at.is_some(), c.provisioned, c.last_heartbeat.map(|t| t.timestamp_micros())))));
    m.insert("queued", format!("{queued:?}"));
    m.insert("agent", d.agent_id.is_some().to_string());
    m.insert("ciphertext", d.i_data.iter().any(|a| !a.ciphertext.is_empty()).to_string());
    let unresolved = repo.unresolved_mints(later).await.unwrap();
    m.insert("unresolved mint", unresolved.iter().any(|(s, _)| *s == p.seal).to_string());
    let at_rest = repo.sandboxes_at_rest().await.unwrap();
    m.insert("at rest", format!("{:?}", at_rest.into_iter().find(|r| r.seal_id == p.seal).map(|r| (r.sandbox_id, r.stage, r.is_boot_on, r.has_ticket))));
    let unpublished = repo.unpublished_cards(later).await.unwrap();
    m.insert("unpublished", unpublished.contains(&p.seal).to_string());
    m
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Settle(bool),
    MarkSet,
    MarkClear,
    MarkClearAll,
    Extend,
    DeadlineStage(bool),
    SweepStage,
    OwnerStage,
    Warning,
    Bind,
    Running,
    StopDone,
    BootAgain,
    Enqueue,
    EnqueueDone,
    ContainerFailed,
    ClearDeadline,
    StorageFailed,
    MintFailed,
    StorageDone,
    NewBoot,
    SettleAll,
    StopRefused,
    Reset,
    AgentId,
    Starting,
    BindAgain,
    BindAfterDeadline,
    Transfer,
    TransferReadTwice,
    Arm,
    EndStart,
    CloseMint,
}

async fn apply(p: &Pair, repo: &dyn DeploymentRepo, op: Op) -> String {
    let now = p.t0;
    let seal = p.seal;
    let failed = StageStatus::Failed {
        at: now,
        reason: "op".into(),
    };
    let stopped = StageStatus::Stopped {
        at: now,
        reason: "op".into(),
    };
    match op {
        Op::Settle(id) => format!(
            "{:?}",
            repo.resolve_abandoned_stages(seal, id, "settled".into(), now, now + Duration::minutes(5))
                .await
                .unwrap()
        ),
        Op::MarkSet => repo.set_start_seen_at(seal, SB, Some(now)).await.unwrap().to_string(),
        Op::MarkClear => repo.set_start_seen_at(seal, SB, None).await.unwrap().to_string(),
        Op::MarkClearAll => {
            repo.clear_start_seen_at(seal).await.unwrap();
            String::new()
        }
        Op::Extend => repo
            .set_provision_deadline_if(
                seal,
                now - Duration::minutes(1),
                Some("resume_not_started".into()),
                now + Duration::minutes(5),
            )
            .await
            .unwrap()
            .to_string(),
        Op::DeadlineStage(stop) => repo
            .set_provision_stage_if(seal, SB, now, if stop { stopped } else { failed })
            .await
            .unwrap()
            .to_string(),
        Op::SweepStage => repo
            .set_container_stage_if(seal, SB, "confirmed", Some(now - Duration::minutes(15)), stopped)
            .await
            .unwrap()
            .to_string(),
        Op::OwnerStage => {
            let tag = repo.get(seal).await.unwrap().unwrap().container_stage.state_tag();
            repo.set_container_stage_if(seal, SB, tag, None, failed)
                .await
                .unwrap()
                .to_string()
        }
        Op::Warning => repo
            .set_container_warning(seal, "op warning".into(), now)
            .await
            .unwrap()
            .to_string(),
        Op::Bind => {
            let c = claim(repo, seal).await;
            repo.bind_status_boot(seal, &record(), [8u8; 32], None, &c)
                .await
                .unwrap()
                .to_string()
        }
        Op::Running => repo
            .apply_status_report(
                seal,
                [9u8; 32],
                StageStatus::Confirmed { at: now },
                None,
                &serde_json::from_value(serde_json::json!({"level":"running","at":now})).unwrap(),
            )
            .await
            .unwrap()
            .to_string(),
        Op::StopDone => {
            let generation = repo.runtime_generation(seal).await.unwrap();
            repo.complete_runtime_stop(seal, Some(SB), generation, stopped)
                .await
                .unwrap()
                .to_string()
        }
        Op::BootAgain => {
            let boot = repo.boot_authorization(seal).await.unwrap().unwrap();
            let generation = match repo
                .prepare_status_resume(seal, SB, boot.generation, Address::ZERO)
                .await
            {
                Ok(generation) => generation,
                Err(e) => return e.to_string(),
            };
            let moved = repo
                .transition_runtime(
                    seal,
                    Some(SB),
                    generation,
                    StageStatus::Submitted {
                        tx_hash: None,
                        at: now,
                    },
                    Some(now + Duration::minutes(5)),
                    Some("resume_not_started".into()),
                )
                .await
                .unwrap();
            format!("{generation:?} {moved}")
        }
        Op::Enqueue => {
            repo.enqueue_operator_teardown(seal, SB).await.unwrap();
            repo.enqueue_operator_teardown(seal, SB).await.unwrap();
            String::new()
        }
        Op::EnqueueDone => {
            repo.enqueue_operator_teardown(seal, SB).await.unwrap();
            repo.complete_operator_teardown(seal, SB).await.unwrap();
            String::new()
        }
        Op::ContainerFailed => {
            repo.set_container_stage(seal, failed).await.unwrap();
            String::new()
        }
        Op::ClearDeadline => {
            repo.set_provision_deadline(seal, None, None).await.unwrap();
            String::new()
        }
        Op::StorageFailed => {
            repo.set_storage_stage(seal, failed).await.unwrap();
            String::new()
        }
        Op::MintFailed => {
            repo.set_mint_stage(seal, failed).await.unwrap();
            String::new()
        }
        Op::StorageDone => {
            repo.set_storage_stage(seal, StageStatus::Confirmed { at: now })
                .await
                .unwrap();
            String::new()
        }
        Op::NewBoot => format!(
            "{:?}",
            repo.prepare_status_boot(seal, Some([8u8; 32]), Address::ZERO)
                .await
                .map_err(|e| e.to_string())
        ),
        Op::SettleAll => {
            let settled = repo.settle_identities().await.unwrap();
            let mine = settled.into_iter().find(|(s, _)| *s == seal);
            format!("{:?}", mine.map(|(_, how)| how))
        }
        Op::AgentId => {
            let agent = alloy::primitives::U256::from_be_bytes(seal.0) >> 8;
            repo.set_agent_id(seal, agent).await.unwrap();
            String::new()
        }
        Op::Starting => repo
            .apply_status_report(
                seal,
                [9u8; 32],
                StageStatus::Submitted {
                    tx_hash: None,
                    at: now,
                },
                None,
                &serde_json::from_value(serde_json::json!({"level":"starting","at":now})).unwrap(),
            )
            .await
            .unwrap()
            .to_string(),
        Op::BindAgain => {
            let mut out = String::new();
            for token in [[7u8; 32], [8u8; 32]] {
                let c = claim(repo, seal).await;
                let bound = repo.bind_status_boot(seal, &record(), token, None, &c).await;
                out += &format!("{} ", bound.unwrap());
                repo.set_provision_deadline_if(
                    seal,
                    now - Duration::minutes(1),
                    Some("resume_not_started".into()),
                    now - Duration::minutes(2),
                )
                .await
                .unwrap();
            }
            out
        }
        Op::BindAfterDeadline => {
            let boot = repo.boot_authorization(seal).await.unwrap().unwrap();
            repo.bind_runtime_sandbox(seal, "sb-late".into(), boot.generation, None)
                .await
                .unwrap()
                .to_string()
        }
        Op::Transfer => {
            let Some(agent) = repo.get(seal).await.unwrap().unwrap().agent_id else {
                return "no agent".into();
            };
            format!(
                "{:?}",
                repo.clear_container_binding(agent, Address::repeat_byte(9))
                    .await
                    .unwrap()
            )
        }
        Op::TransferReadTwice => {
            let Some(agent) = repo.get(seal).await.unwrap().unwrap().agent_id else {
                return "no agent".into();
            };
            repo.set_container_stage(seal, stopped).await.unwrap();
            format!(
                "{:?}",
                repo.clear_container_binding(agent, Address::ZERO)
                    .await
                    .unwrap()
            )
        }
        Op::Arm => repo
            .arm_missing_deadlines(now)
            .await
            .unwrap()
            .contains(&seal)
            .to_string(),
        Op::CloseMint => {
            let tx = B256::repeat_byte(0x5a);
            let other = repo
                .close_mint(seal, Some(B256::repeat_byte(1)), failed.clone())
                .await
                .unwrap();
            let without = repo.close_mint(seal, None, failed.clone()).await.unwrap();
            let sent = StageStatus::Submitted {
                tx_hash: Some(tx),
                at: now,
            };
            repo.set_mint_stage(seal, sent).await.unwrap();
            let theirs = repo.close_mint(seal, Some(tx), failed).await.unwrap();
            format!("{other} {without} {theirs}")
        }
        Op::EndStart => {
            let deadline = now - Duration::minutes(1);
            let held = repo
                .end_start_without_sandbox(seal, deadline, failed.clone())
                .await
                .unwrap();
            repo.reset_container_track(seal, Some(SB)).await.unwrap();
            let Ok(generation) = repo
                .prepare_status_boot(seal, Some([8u8; 32]), Address::ZERO)
                .await
            else {
                return format!("{held} no boot");
            };
            let begun = repo
                .transition_runtime(
                    seal,
                    None,
                    generation,
                    StageStatus::Submitted {
                        tx_hash: None,
                        at: now,
                    },
                    Some(deadline),
                    None,
                )
                .await
                .unwrap();
            let other = repo
                .end_start_without_sandbox(seal, now, failed.clone())
                .await
                .unwrap();
            let ended = repo
                .end_start_without_sandbox(seal, deadline, failed)
                .await
                .unwrap();
            format!("{held} {begun} {other} {ended}")
        }
        Op::StopRefused => repo
            .record_provision_error(seal, "stop refused: op".into(), false, None)
            .await
            .unwrap()
            .to_string(),
        Op::Reset => repo
            .reset_container_track(seal, Some(SB))
            .await
            .unwrap()
            .to_string(),
    }
}

async fn compare(pool: &PgPool, s: &Seed, op: Op, diffs: &mut Vec<String>) {
    let p = seed(pool, s).await;
    let before = (snapshot(&p, p.pg.as_ref()).await, snapshot(&p, &p.mem).await);
    if before.0 != before.1 {
        diffs.push(format!("SEED {s:?}: {:?} vs {:?}", before.0, before.1));
    }
    let a = apply(&p, p.pg.as_ref(), op).await;
    let b = apply(&p, &p.mem, op).await;
    if a != b {
        diffs.push(format!("{op:?} {s:?}: answers pg={a} mock={b}"));
    }
    let (x, y) = (snapshot(&p, p.pg.as_ref()).await, snapshot(&p, &p.mem).await);
    for (k, v) in &x {
        if y[k] != *v {
            diffs.push(format!("{op:?} {s:?}: {k} pg={v} mock={}", y[k]));
        }
    }
    let column: String = sqlx::query_scalar("SELECT phase FROM deployments WHERE seal_id=$1")
        .bind(p.seal.as_slice())
        .fetch_one(&p.pool)
        .await
        .unwrap();
    let derived = p.pg.get(p.seal).await.unwrap().unwrap().phase;
    let derived = serde_json::to_value(derived).unwrap().as_str().unwrap().to_string();
    if column != derived {
        diffs.push(format!("{op:?} {s:?}: phase column={column} derived={derived}"));
    }
    sqlx::query("DELETE FROM deployments WHERE seal_id=$1")
        .bind(p.seal.as_slice())
        .execute(&p.pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn postgres_and_the_mock_agree() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = connect(&url).await.unwrap();
    sqlx::query("DELETE FROM deployments").execute(&pool).await.unwrap();
    let mut diffs = Vec::new();
    let mut n = 0;
    let tracks = ["not_started", "submitted", "confirmed", "failed"];
    let containers = ["not_started", "submitted", "confirmed", "stopped", "failed"];
    for evidence in EVIDENCE {
        for storage in tracks {
            for mint in tracks {
                for container in containers {
                    for (deadline, provisioned) in [(false, false), (false, true), (true, true)] {
                        let s = Seed {
                            storage,
                            mint,
                            container,
                            deadline,
                            provisioned,
                            evidence,
                        };
                        for op in [
                            Op::Settle(false),
                            Op::Settle(true),
                            Op::SettleAll,
                            Op::StorageFailed,
                            Op::StorageDone,
                            Op::MintFailed,
                            Op::CloseMint,
                            Op::AgentId,
                            Op::Running,
                        ] {
                            compare(&pool, &s, op, &mut diffs).await;
                            n += 1;
                        }
                    }
                }
            }
        }
    }
    let identities = [
        ("confirmed", "confirmed"),
        ("failed", "confirmed"),
        ("submitted", "confirmed"),
        ("confirmed", "submitted"),
        ("confirmed", "failed"),
    ];
    for (storage, mint) in identities {
        for container in containers {
            for deadline in [false, true] {
                for provisioned in [false, true] {
                    for evidence in [EVIDENCE[0], EVIDENCE[3]] {
                        let s = Seed {
                            storage,
                            mint,
                            container,
                            deadline,
                            provisioned,
                            evidence,
                        };
                        for op in [
                            Op::MarkSet,
                            Op::MarkClear,
                            Op::MarkClearAll,
                            Op::Extend,
                            Op::DeadlineStage(true),
                            Op::DeadlineStage(false),
                            Op::SweepStage,
                            Op::OwnerStage,
                            Op::Warning,
                            Op::Bind,
                            Op::BindAgain,
                            Op::BindAfterDeadline,
                            Op::Starting,
                            Op::StopDone,
                            Op::BootAgain,
                            Op::Enqueue,
                            Op::EnqueueDone,
                            Op::ContainerFailed,
                            Op::ClearDeadline,
                            Op::NewBoot,
                            Op::StopRefused,
                            Op::Reset,
                            Op::Transfer,
                            Op::TransferReadTwice,
                            Op::Arm,
                            Op::EndStart,
                        ] {
                            compare(&pool, &s, op, &mut diffs).await;
                            n += 1;
                        }
                    }
                }
            }
        }
    }
    let shown: Vec<&str> = diffs.iter().take(60).map(String::as_str).collect();
    assert!(
        diffs.is_empty(),
        "{} differences in {n} cases:\n{}",
        diffs.len(),
        shown.join("\n")
    );
}

async fn agree_after_told_refusal(
    pool: &PgPool,
    container: &'static str,
    text: &str,
    stage_at: DateTime<Utc>,
) -> (Option<String>, Option<String>) {
    let s = Seed {
        storage: "confirmed",
        mint: "confirmed",
        container,
        deadline: false,
        provisioned: true,
        evidence: EVIDENCE[0],
    };
    let p = seed(pool, &s).await;
    for repo in [p.pg.as_ref() as &dyn DeploymentRepo, &p.mem] {
        repo.record_provision_error(p.seal, text.into(), false, None)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE deployments SET container_stage=$2 WHERE seal_id=$1")
        .bind(p.seal.as_slice())
        .bind(serde_json::to_value(stage(container, stage_at)).unwrap())
        .execute(pool)
        .await
        .unwrap();
    {
        let mut rows = p.mem.by_seal.lock().unwrap();
        rows.get_mut(&p.seal).unwrap().container_stage = stage(container, stage_at);
    }
    let mut told = Vec::new();
    for repo in [p.pg.as_ref() as &dyn DeploymentRepo, &p.mem] {
        let c = claim(repo, p.seal).await;
        assert!(repo
            .bind_status_boot(p.seal, &record(), [3u8; 32], None, &c)
            .await
            .unwrap());
        told.push(repo.get(p.seal).await.unwrap().unwrap());
    }
    (
        told[0].last_provision_error.clone(),
        told[1].last_provision_error.clone(),
    )
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn a_told_refusal_newer_than_the_boot_stays_in_the_row() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = connect(&url).await.unwrap();
    let (pg, mem) = agree_after_told_refusal(
        &pool,
        "confirmed",
        "stop refused: the chain did not answer; sign it again",
        Utc::now() - Duration::minutes(1),
    )
    .await;
    for (store, told) in [("pg", pg), ("mem", mem)] {
        assert_eq!(
            told.as_deref(),
            Some("stop refused: the chain did not answer; sign it again"),
            "{store}: the new container's boot wiped what the owner was told"
        );
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn a_told_refusal_older_than_the_last_start_goes() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = connect(&url).await.unwrap();
    let (pg, mem) = agree_after_told_refusal(
        &pool,
        "confirmed",
        "stop refused: the chain did not answer; sign it again",
        Utc::now() + Duration::minutes(1),
    )
    .await;
    for (store, told) in [("pg", pg), ("mem", mem)] {
        assert_eq!(told, None, "{store}: a refusal from before the last start stays");
    }
}

#[tokio::test]
#[ignore = "requires an isolated AGENTDNA_TEST_DATABASE_URL"]
async fn a_rejection_of_the_provision_itself_goes() {
    let url = std::env::var("AGENTDNA_TEST_DATABASE_URL").expect("isolated DB URL");
    let pool = connect(&url).await.unwrap();
    let (pg, mem) = agree_after_told_refusal(
        &pool,
        "confirmed",
        "some other error of an earlier provision",
        Utc::now() - Duration::minutes(1),
    )
    .await;
    for (store, told) in [("pg", pg), ("mem", mem)] {
        assert_eq!(told, None, "{store}: only a told refusal stays");
    }
}
