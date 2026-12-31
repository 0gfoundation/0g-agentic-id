use super::*;
use attestor_shared::auth::status::binding_hash;
use attestor_shared::mocks::EntryFate;
use attestor_shared::runtime_creates::{PendingRuntimeCreate, RuntimeCreateRepo};
use attestor_shared::{AgentId, IDataArtifact};
use std::collections::{BTreeMap, BTreeSet};

async fn retry_job(w: &World) -> anyhow::Result<()> {
    let artifacts = row(w).await.i_data;
    let payload = JobPayload::ResumeDeploy {
        seal_id: seal(),
        artifacts,
        sandbox_envelope: Some(envelope("create", "")),
    };
    jobs::run(&w.ctx, payload).await
}

#[derive(Clone)]
struct Rng(Arc<Mutex<u64>>);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(Arc::new(Mutex::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)))
    }
    fn next(&self) -> u64 {
        let mut s = self.0.lock().unwrap();
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }
    fn below(&self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
    fn chance(&self, percent: u64) -> bool {
        self.below(100) < percent
    }
    async fn pause(&self) {
        tokio::time::sleep(std::time::Duration::from_millis(self.below(40))).await;
    }
}

struct Bx {
    state: &'static str,
    ticket: [u8; 32],
    started_at: i64,
    token: Option<[u8; 32]>,
}

struct Prov {
    repo: Arc<InMemoryDeploymentRepo>,
    rng: Rng,
    boxes: Mutex<BTreeMap<String, Bx>>,
    n: std::sync::atomic::AtomicU64,
    flaky: std::sync::atomic::AtomicBool,
    broken_rule: Mutex<Vec<String>>,
    log: Mutex<Vec<String>>,
}

impl Prov {
    fn say(&self, s: String) {
        self.log.lock().unwrap().push(s);
    }
    fn fails(&self, percent: u64) -> bool {
        self.flaky.load(Ordering::SeqCst) && self.rng.chance(percent)
    }
}

#[async_trait::async_trait]
impl SandboxClient for Prov {
    async fn create(
        &self,
        _seal: SealId,
        _envelope: &SandboxEnvelope,
        ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse> {
        self.rng.pause().await;
        if self.fails(15) {
            self.say("create refused".into());
            anyhow::bail!("create refused")
        }
        let id = format!("sb-{}", self.n.fetch_add(1, Ordering::SeqCst));
        self.boxes.lock().unwrap().insert(
            id.clone(),
            Bx {
                state: "started",
                ticket: binding_hash(ticket.unwrap_or_default()),
                started_at: 0,
                token: None,
            },
        );
        self.say(format!("provider made {id}"));
        self.rng.pause().await;
        Ok(SandboxCreateResponse {
            id,
            state: Some("creating".into()),
            created_at: None,
            container_pubkey: Some(vec![2; 33]),
        })
    }
    async fn start(&self, _seal: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.rng.pause().await;
        let raw = B64.decode(&envelope.signed_message_b64).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let id = v["resource_id"].as_str().unwrap().to_string();
        if self.fails(20) {
            anyhow::bail!("start refused")
        }
        if let Some(b) = self.boxes.lock().unwrap().get_mut(&id) {
            if b.state == "stopped" {
                b.state = "started";
                b.token = None;
            }
        }
        self.say(format!("owner started {id}"));
        self.rng.pause().await;
        Ok(())
    }
    async fn stop(&self, seal: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        let raw = B64.decode(&envelope.signed_message_b64).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        self.stop_as_app(seal, v["resource_id"].as_str().unwrap()).await
    }
    async fn admin_delete(&self, id: &str) -> anyhow::Result<()> {
        self.rng.pause().await;
        if self.fails(35) {
            anyhow::bail!("delete refused")
        }
        let d = self.repo.get(seal()).await?.unwrap();
        if d.sandbox_id.as_deref() == Some(id) {
            self.broken_rule
                .lock()
                .unwrap()
                .push(format!("deleted {id} while the row holds it ({:?})", d.phase));
        }
        if let Some(b) = self.boxes.lock().unwrap().get_mut(id) {
            b.state = "deleted";
        }
        self.say(format!("deleted {id}"));
        Ok(())
    }
    async fn get_sandbox(&self, id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        self.rng.pause().await;
        if self.fails(15) {
            anyhow::bail!("lookup failed")
        }
        Ok(self
            .boxes
            .lock()
            .unwrap()
            .get(id)
            .filter(|b| b.state != "deleted")
            .map(|b| SandboxInfo {
                id: id.into(),
                state: b.state.into(),
                desired_state: Some(b.state.into()),
                            stop_reason: None,
            }))
    }
    async fn grant_lookup(
        &self,
        _o: Address,
        _g: Address,
    ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
        Ok(None)
    }
    async fn relay_grant(
        &self,
        _e: &SandboxEnvelope,
        _b: Option<&str>,
        _r: bool,
    ) -> anyhow::Result<(u16, String)> {
        anyhow::bail!("unused")
    }
    async fn start_as_app(&self, _s: SealId, _id: &str) -> anyhow::Result<()> {
        anyhow::bail!("unused")
    }
    async fn stop_as_app(&self, _s: SealId, id: &str) -> anyhow::Result<()> {
        self.rng.pause().await;
        if self.fails(30) {
            anyhow::bail!("stop refused")
        }
        if let Some(b) = self.boxes.lock().unwrap().get_mut(id) {
            if b.state == "started" {
                b.state = "stopped";
                b.token = None;
            }
        }
        self.say(format!("stopped {id}"));
        Ok(())
    }
}

struct RndStorage {
    inner: Arc<ConfigurableStorage>,
    rng: Rng,
    flaky: Arc<std::sync::atomic::AtomicBool>,
    landed: Arc<std::sync::atomic::AtomicBool>,
}
#[async_trait::async_trait]
impl StorageClient for RndStorage {
    async fn compute_root(&self, data: &[u8]) -> anyhow::Result<B256> {
        anyhow::ensure!(!self.fails(5), "the storage node did not answer");
        self.inner.compute_root(data).await
    }
    async fn holds(&self, _root: B256) -> anyhow::Result<bool> {
        self.rng.pause().await;
        anyhow::ensure!(!self.fails(15), "the index did not answer");
        Ok(self.landed.load(Ordering::SeqCst))
    }
    async fn knows(&self, root: B256) -> anyhow::Result<bool> {
        self.rng.pause().await;
        anyhow::ensure!(!self.fails(15), "the nodes did not answer");
        self.inner.knows(root).await
    }
    async fn entry_for(&self, content: &[u8]) -> anyhow::Result<attestor_shared::EntryCall> {
        self.rng.pause().await;
        anyhow::ensure!(!self.fails(15), "no price");
        self.inner.entry_for(content).await
    }
    async fn put(&self, content: Vec<u8>) -> anyhow::Result<()> {
        for _ in 0..self.rng.below(5) {
            self.rng.pause().await;
        }
        let fails = self.fails(35);
        if fails && self.rng.chance(60) {
            anyhow::bail!("upload timed out")
        }
        self.inner.put(content).await?;
        self.landed.store(true, Ordering::SeqCst);
        anyhow::ensure!(!fails, "no answer to the upload");
        Ok(())
    }
}

impl RndStorage {
    fn fails(&self, percent: u64) -> bool {
        self.flaky.load(Ordering::SeqCst) && self.rng.chance(percent)
    }
}

struct RndChain {
    inner: Arc<ConfigurableChain>,
    rng: Rng,
    flaky: Arc<std::sync::atomic::AtomicBool>,
    entries: Mutex<BTreeSet<B256>>,
    paid: Arc<Mutex<BTreeMap<B256, u32>>>,
}
#[async_trait::async_trait]
impl ChainClient for RndChain {
    async fn register_with_seal(&self, params: MintParams) -> anyhow::Result<B256> {
        self.rng.pause().await;
        if self.flaky.load(Ordering::SeqCst) && self.rng.chance(15) {
            anyhow::bail!("nonce lock timed out")
        }
        let minted = self.inner.get_agent_id_by_seal_id(params.seal_id).await?;
        *self.inner.minted_meanwhile.lock().unwrap() = minted;
        let r = self.inner.register_with_seal(params).await;
        self.rng.pause().await;
        if self.flaky.load(Ordering::SeqCst) && self.rng.chance(10) {
            anyhow::bail!("timed out; broadcast status is unknown")
        }
        if self.flaky.load(Ordering::SeqCst) && minted.is_none() && self.rng.chance(20) {
            if let Ok(tx) = &r {
                self.inner.seal_to_agent.lock().unwrap().clear();
                if self.rng.chance(50) {
                    self.inner.dropped.lock().unwrap().insert(*tx);
                } else {
                    let mut receipts = self.inner.receipts.lock().unwrap();
                    let receipt = receipts.get_mut(tx).unwrap();
                    receipt.success = false;
                    receipt.agent_id = None;
                }
            }
        }
        r
    }
    async fn wait_receipt(&self, tx: B256) -> anyhow::Result<ReceiptSummary> {
        for _ in 0..self.rng.below(5) {
            self.rng.pause().await;
        }
        if self.flaky.load(Ordering::SeqCst) && self.rng.chance(20) {
            anyhow::bail!("timeout waiting for tx receipt")
        }
        let outcome = self.transaction_outcome(tx).await?;
        anyhow::ensure!(
            !matches!(outcome, TransactionOutcome::Unknown),
            "no receipt in time"
        );
        self.inner.wait_receipt(tx).await
    }
    async fn register_entry(&self, call: attestor_shared::EntryCall) -> anyhow::Result<B256> {
        self.rng.pause().await;
        let root = ConfigurableStorage::root_in(&call);
        let fate = match self.rng.below(100) {
            _ if !self.flaky.load(Ordering::SeqCst) => EntryFate::Mined,
            0..=9 => EntryFate::NoRoom,
            10..=19 => EntryFate::Unclear,
            20..=29 => EntryFate::Reverted,
            _ => EntryFate::Mined,
        };
        *self.inner.entry_fate.lock().unwrap() = fate;
        if fate == EntryFate::Unclear && self.rng.chance(50) {
            *self.inner.entry_fate.lock().unwrap() = EntryFate::Mined;
            self.inner.register_entry(call).await?;
            *self.paid.lock().unwrap().entry(root).or_default() += 1;
            anyhow::bail!("timed out; broadcast status is unknown")
        }
        let tx = self.inner.register_entry(call).await?;
        self.entries.lock().unwrap().insert(tx);
        if fate == EntryFate::Mined {
            *self.paid.lock().unwrap().entry(root).or_default() += 1;
        }
        self.rng.pause().await;
        Ok(tx)
    }
    async fn transaction_outcome(&self, tx: B256) -> anyhow::Result<TransactionOutcome> {
        if self.flaky.load(Ordering::SeqCst) && self.rng.chance(20) {
            anyhow::ensure!(!self.entries.lock().unwrap().contains(&tx), "rpc");
            return Ok(TransactionOutcome::Unknown);
        }
        self.inner.transaction_outcome(tx).await
    }
    async fn get_agent_id_by_seal_id(&self, s: SealId) -> anyhow::Result<Option<AgentId>> {
        self.inner.get_agent_id_by_seal_id(s).await
    }
    async fn owner_of(&self, agent: AgentId) -> anyhow::Result<Address> {
        if self.flaky.load(Ordering::SeqCst) && self.rng.chance(5) {
            anyhow::bail!("rpc")
        }
        self.inner.owner_of(agent).await
    }
    async fn is_valid_framework_hash(&self, hash: B256) -> anyhow::Result<bool> {
        self.inner.is_valid_framework_hash(hash).await
    }
    async fn is_trusted_attestor(&self, addr: Address) -> anyhow::Result<bool> {
        self.inner.is_trusted_attestor(addr).await
    }
    async fn identity_registry_of(&self, r: Address) -> anyhow::Result<Address> {
        self.inner.identity_registry_of(r).await
    }
    async fn is_acknowledged(&self, r: Address, u: Address, a: &str) -> anyhow::Result<bool> {
        self.inner.is_acknowledged(r, u, a).await
    }
    async fn sandbox_balance(&self, s: Address, u: Address, p: Address) -> anyhow::Result<U256> {
        self.inner.sandbox_balance(s, u, p).await
    }
    async fn token_uri(&self, agent: AgentId) -> anyhow::Result<String> {
        self.inner.token_uri(agent).await
    }
    async fn intelligent_datas_of(&self, a: AgentId) -> anyhow::Result<Vec<IntelligentData>> {
        self.inner.intelligent_datas_of(a).await
    }
    async fn sealed_keys_of(&self, a: AgentId) -> anyhow::Result<Vec<Bytes>> {
        self.inner.sealed_keys_of(a).await
    }
    async fn clone_authorizer_of(&self, a: AgentId) -> anyhow::Result<Address> {
        self.inner.clone_authorizer_of(a).await
    }
    async fn can_clone(
        &self,
        x: Address,
        s: AgentId,
        t: Address,
        c: Address,
        d: Bytes,
    ) -> anyhow::Result<bool> {
        self.inner.can_clone(x, s, t, c, d).await
    }
    async fn clone_from(&self, params: CloneFromParams) -> anyhow::Result<B256> {
        ChainClient::clone_from(self.inner.as_ref(), params).await
    }
    async fn set_agent_uri(&self, a: AgentId, uri: String) -> anyhow::Result<B256> {
        self.inner.set_agent_uri(a, uri).await
    }
}

struct Noted {
    inner: Arc<dyn RuntimeCreateRepo>,
    seen: Arc<Mutex<BTreeSet<String>>>,
    rng: Rng,
}
#[async_trait::async_trait]
impl RuntimeCreateRepo for Noted {
    async fn record(&self, r: &PendingRuntimeCreate) -> anyhow::Result<()> {
        self.rng.pause().await;
        self.inner.record(r).await?;
        self.seen.lock().unwrap().insert(r.sandbox_id.clone());
        self.rng.pause().await;
        Ok(())
    }
    async fn pending(&self) -> anyhow::Result<Vec<PendingRuntimeCreate>> {
        self.inner.pending().await
    }
    async fn has_pending(&self, s: SealId, g: i64) -> anyhow::Result<bool> {
        self.inner.has_pending(s, g).await
    }
    async fn mark_attempt(&self, r: &PendingRuntimeCreate) -> anyhow::Result<()> {
        self.inner.mark_attempt(r).await
    }
    async fn complete_key(&self, s: SealId, g: i64, b: &str) -> anyhow::Result<()> {
        self.rng.pause().await;
        self.inner.complete_key(s, g, b).await
    }
}

async fn box_provisions(repo: &InMemoryDeploymentRepo, prov: &Prov, id: &str) -> bool {
    let d = repo.get(seal()).await.unwrap().unwrap();
    let Some(auth) = repo.boot_authorization(seal()).await.unwrap() else {
        return false;
    };
    let (ticket, started_at) = {
        let mut boxes = prov.boxes.lock().unwrap();
        let b = boxes.get_mut(id).unwrap();
        if b.state != "started" {
            return false;
        }
        b.started_at += 1;
        (b.ticket, b.started_at)
    };
    let failed = d.storage_stage.is_failed() || d.mint_stage.is_failed();
    prov.rng.pause().await;
    let claim = BootClaim {
        generation: auth.generation,
        ticket_hash: ticket,
        boot_id: B256::repeat_byte(0x42),
        started_at: Utc::now().timestamp_nanos_opt().unwrap() + started_at,
    };
    let mut token = [0u8; 32];
    token[..8].copy_from_slice(&prov.rng.next().to_be_bytes());
    if !auth.enabled || auth.sandbox_id.as_deref() != Some(id) || failed {
        return false;
    }
    let ok = repo
        .bind_status_boot(seal(), &record(), token, None, &claim)
        .await
        .unwrap();
    if ok {
        let d = repo.get(seal()).await.unwrap().unwrap();
        if d.sandbox_id.as_deref() != Some(id) {
            prov.broken_rule
                .lock()
                .unwrap()
                .push(format!("{id} got the key but the row holds {:?}", d.sandbox_id));
        }
        if let Some(b) = prov.boxes.lock().unwrap().get_mut(id) {
            b.token = Some(token);
        }
        prov.say(format!("{id} provisioned"));
    }
    ok
}

async fn box_reports(repo: &InMemoryDeploymentRepo, prov: &Prov, id: &str, can_boot: bool) {
    let token = prov.boxes.lock().unwrap().get(id).and_then(|b| b.token);
    let Some(token) = token else { return };
    if !can_boot {
        prov.say(format!("{id} waits for its mint or its data"));
        return;
    }
    let now = Utc::now();
    let ok = repo
        .apply_status_report(
            seal(),
            token,
            StageStatus::Confirmed { at: now },
            None,
            &ContainerStatus {
                level: ContainerReportStatus::Running,
                reason: None,
                at: now,
            },
        )
        .await
        .unwrap();
    prov.say(format!("{id} reports running: accepted={ok}"));
}

async fn leave_an_old_row(w: &World, prov: &Prov, landed: &std::sync::atomic::AtomicBool) {
    const OLD: &str = "sb-old";
    let rng = &prov.rng;
    let pick = |tags: &[&'static str]| tags[rng.below(tags.len() as u64) as usize];
    let at = Utc::now() - Duration::days(9);
    let stage = |tag: &str| match tag {
        "not_started" => StageStatus::NotStarted,
        "submitted" => StageStatus::Submitted { tx_hash: None, at },
        "confirmed" => StageStatus::Confirmed { at },
        "stopped" => StageStatus::Stopped {
            at,
            reason: "user_stop".into(),
        },
        _ => StageStatus::Failed {
            at,
            reason: "left by an earlier release".into(),
        },
    };
    let tracks = ["confirmed", "failed", "submitted", "not_started"];
    let container = pick(&["submitted", "confirmed", "stopped", "failed", "not_started"]);
    let (storage, mint) = (pick(&tracks), pick(&tracks));
    let ran = container == "confirmed" || rng.chance(40);
    let is_minted = ran || mint == "confirmed" || rng.chance(50);
    let agent = U256::from(77u64);
    landed.store(ran || storage == "confirmed" || rng.chance(30), Ordering::SeqCst);
    if is_minted {
        w.chain.seal_to_agent.lock().unwrap().insert(seal(), agent);
    }
    if mint == "confirmed" {
        w.repo.by_agent.lock().unwrap().insert(agent, seal());
    }
    let put = |storage: &str, mint: &str, container: &str| {
        let mut rows = w.repo.by_seal.lock().unwrap();
        let d = rows.get_mut(&seal()).unwrap();
        d.storage_stage = stage(storage);
        d.mint_stage = stage(mint);
        d.container_stage = stage(container);
        d.provision_deadline = None;
    };
    put("confirmed", "confirmed", "not_started");
    let holds_one = rng.chance(85);
    let is_on = match container {
        "stopped" => false,
        "failed" => rng.chance(50),
        _ => rng.chance(85),
    };
    if holds_one {
        w.repo
            .prepare_status_boot(seal(), Some([7; 32]), Address::ZERO)
            .await
            .unwrap();
        w.repo
            .set_sandbox_id(seal(), OLD.into(), Some(vec![2; 33]))
            .await
            .unwrap();
        let state = if container != "stopped" && rng.chance(75) {
            "started"
        } else {
            "stopped"
        };
        let mut old = Bx {
            state,
            ticket: [7; 32],
            started_at: 1,
            token: None,
        };
        if is_on && state == "started" && rng.chance(70) {
            old.token = container_provisions(&w.repo, seal()).await;
        }
        prov.boxes.lock().unwrap().insert(OLD.into(), old);
        let mut boots = w.repo.boot_authorizations.lock().unwrap();
        boots.get_mut(&seal()).unwrap().enabled = is_on;
    }
    put(storage, mint, container);
    if ran || rng.chance(30) {
        w.repo.heartbeats.lock().unwrap().insert(seal(), at);
    }
    let content = Bytes::from(vec![3; 32]);
    let root = alloy::primitives::keccak256(&content);
    let mut rows = w.repo.by_seal.lock().unwrap();
    let d = rows.get_mut(&seal()).unwrap();
    d.agent_id = (mint == "confirmed").then_some(agent);
    d.agent_card = serde_json::json!({"name": "Sage", "description": "helper"});
    d.i_data = if rng.chance(50) {
        vec![IDataArtifact {
            role: "persona".into(),
            description: "{}".into(),
            storage_root: attestor_shared::StorageRoot {
                root_hash: root,
                indexer: "indexer.example".into(),
                size: 32,
            },
            sealed_key: Bytes::from_static(b"sealed"),
            data_hash: root,
            ciphertext: content,
        }]
    } else {
        Vec::new()
    };
    d.phase = attestor_shared::derive_phase(&d.storage_stage, &d.mint_stage, &d.container_stage);
    d.updated_at = at;
    w.chain.seed_idata(
        vec![IntelligentData {
            description: "{}".into(),
            data_hash: root,
        }],
        vec![Bytes::from_static(b"sealed")],
    );
    prov.say(format!(
        "old row: storage={storage} mint={mint} container={container} on chain={is_minted} landed={} copy={} sandbox={holds_one} boot on={is_on}",
        landed.load(Ordering::SeqCst),
        !d.i_data.is_empty()
    ));
}

struct Outcome {
    leaks: Vec<String>,
    broken: Vec<String>,
    stuck: Option<String>,
    log: Vec<String>,
}

async fn history(seed: u64) -> Outcome {
    let rng = Rng::new(seed);
    let flaky = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut w = world();
    let prov = Arc::new(Prov {
        repo: w.repo.clone(),
        rng: rng.clone(),
        boxes: Default::default(),
        n: Default::default(),
        flaky: true.into(),
        broken_rule: Default::default(),
        log: Default::default(),
    });
    let landed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let journaled: Arc<Mutex<BTreeSet<String>>> = Default::default();
    w.ctx.sandbox = prov.clone();
    let paid: Arc<Mutex<BTreeMap<B256, u32>>> = Default::default();
    w.ctx.chain = Arc::new(RndChain {
        inner: w.chain.clone(),
        rng: rng.clone(),
        flaky: flaky.clone(),
        entries: Default::default(),
        paid: paid.clone(),
    });
    w.ctx.storage = Arc::new(RndStorage {
        inner: w.storage.clone(),
        rng: rng.clone(),
        flaky: flaky.clone(),
        landed: landed.clone(),
    });
    w.ctx.runtime_creates = Arc::new(Noted {
        inner: w.ctx.runtime_creates.clone(),
        seen: journaled.clone(),
        rng: rng.clone(),
    });
    let is_old = rng.chance(35);
    let had_a_pass = std::sync::atomic::AtomicBool::new(!is_old);
    if is_old {
        leave_an_old_row(&w, &prov, &landed).await;
        jobs::stop_unjudged_sandboxes(&w.ctx, |_| async { false }).await;
    }
    let unsettled: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    for step in 0..18 {
        let d = row(&w).await;
        let pick = if step == 0 && !is_old { 0 } else { 1 + rng.below(12) };
        let (kind, payload): (&'static str, Option<JobPayload>) = match pick {
            0 => ("deploy", Some(deploy())),
            1 | 2 => (
                "resume_deploy",
                Some(JobPayload::ResumeDeploy {
                    seal_id: seal(),
                    artifacts: d.i_data.clone(),
                    sandbox_envelope: Some(envelope("create", "")),
                }),
            ),
            3 | 4 => ("sandbox_recreate", Some(reset())),
            5 => match d.sandbox_id.clone() {
                Some(sb) => (
                    "sandbox_start",
                    Some(JobPayload::SandboxStart {
                        seal_id: seal(),
                        sandbox_envelope: envelope("start", &sb),
                        delegation: None,
                    }),
                ),
                None => ("", None),
            },
            6 => match d.sandbox_id.clone() {
                Some(sb) => (
                    "sandbox_stop",
                    Some(JobPayload::SandboxStop {
                        seal_id: seal(),
                        sandbox_envelope: envelope("stop", &sb),
                        delegation: None,
                    }),
                ),
                None => ("", None),
            },
            7 if d.agent_id.is_some() && rng.chance(40) => {
                let old = w
                    .repo
                    .clear_container_binding(d.agent_id.unwrap(), Address::repeat_byte(9))
                    .await
                    .unwrap();
                prov.say(format!("transfer, teardown of {old:?}"));
                (
                    "sandbox_teardown",
                    old.map(|sb| JobPayload::SandboxTeardown {
                        seal_id: seal(),
                        expected_sandbox_id: Some(sb),
                    }),
                )
            }
            _ => ("", None),
        };
        let has_job = payload.is_some();
        let side = async {
            for _ in 0..rng.below(4) {
                rng.pause().await;
                match rng.below(6) {
                    5 => {
                        for file in w.first_data.claim(120, 2).await.unwrap() {
                            let limit = if rng.chance(30) { rng.below(300) } else { 3_600_000 };
                            let turn = crate::uploads::store(&w.ctx, file);
                            let _ = tokio::time::timeout(std::time::Duration::from_millis(limit), turn).await;
                        }
                    }
                    0 | 1 => {
                        let id = {
                            let boxes = prov.boxes.lock().unwrap();
                            let live: Vec<String> = boxes
                                .iter()
                                .filter(|(_, b)| b.state == "started")
                                .map(|(k, _)| k.clone())
                                .collect();
                            (!live.is_empty()).then(|| live[rng.below(live.len() as u64) as usize].clone())
                        };
                        if let Some(id) = id {
                            if box_provisions(&w.repo, &prov, &id).await && rng.chance(70) {
                                rng.pause().await;
                                let is_minted = !w.chain.seal_to_agent.lock().unwrap().is_empty();
                                let is_kept = !w.first_data.kept_for(&[seal()]).await.unwrap().is_empty();
                                let can_boot = is_minted && (is_kept || landed.load(Ordering::SeqCst));
                                box_reports(&w.repo, &prov, &id, can_boot).await;
                            }
                        }
                    }
                    2 => {
                        let _ = jobs::recover_created_runtimes(&w.ctx).await;
                        let _ = jobs::reap_operator_teardowns(&w.ctx).await;
                        had_a_pass.store(true, Ordering::SeqCst);
                        jobs::reconcile_with_chain(&w.ctx).await;
                        let dead = unsettled.lock().unwrap().pop();
                        if let Some(kind) = dead {
                            prov.say(format!("settle {kind} meanwhile"));
                            jobs::settle_reaped_job(
                                w.repo.as_ref(),
                                w.events.as_ref(),
                                abandoned(kind),
                            )
                            .await;
                        }
                    }
                    3 if !has_job => {
                        prov.say("deadline pass".into());
                        provision_deadline::reconcile_provision_timeouts(
                            w.repo.as_ref(),
                            w.ctx.runtime_creates.as_ref(),
                            w.ctx.sandbox.as_ref(),
                            w.events.as_ref(),
                            Utc::now() + Duration::minutes(rng.below(45) as i64),
                        )
                        .await;
                    }
                    3 => {}
                    _ => {
                        let mut reports = sweep::ReportPath::unpinned();
                        let alive = rng.chance(70);
                        sweep::reconcile_stale_runners(
                            w.repo.as_ref(),
                            w.ctx.placements.as_ref(),
                            w.ctx.sandbox.as_ref(),
                            w.events.as_ref(),
                            &mut reports,
                            &mut sweep::AccountReportPaths::new(None),
                            |_| async move { alive },
                            Utc::now() + Duration::minutes(rng.below(45) as i64),
                        )
                        .await;
                    }
                }
            }
        };
        if let Some(payload) = payload {
            let limit = if rng.chance(30) { rng.below(300) } else { 3_600_000 };
            prov.say(format!("job {kind} (killed after {limit} ms)"));
            let job = tokio::time::timeout(
                std::time::Duration::from_millis(limit),
                jobs::run(&w.ctx, payload),
            );
            let (res, ()) = tokio::join!(job, side);
            match res {
                Err(_) => {
                    prov.say(format!("job {kind} KILLED"));
                    unsettled.lock().unwrap().push(kind);
                }
                Ok(r) => prov.say(format!("job {kind}: {:?}", r.map_err(|e| e.to_string()))),
            }
        } else {
            side.await;
        }
        let dead = {
            let mut left = unsettled.lock().unwrap();
            (!left.is_empty() && rng.chance(50)).then(|| left.remove(0))
        };
        if let Some(kind) = dead {
            prov.say(format!("settle {kind}"));
            jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned(kind)).await;
        }
        let d = row(&w).await;
        let is_kept = !w.first_data.kept_for(&[seal()]).await.unwrap().is_empty();
        if !is_old && d.agent_id.is_some() && !is_kept && !landed.load(Ordering::SeqCst) {
            prov.broken_rule.lock().unwrap().push("a minted agent's data is nowhere".into());
        }
        let boot = w.repo.boot_authorization(seal()).await.unwrap();
        let reported = w.repo.heartbeats.lock().unwrap().contains_key(&seal());
        if (d.storage_stage.is_failed() || d.mint_stage.is_failed())
            && had_a_pass.load(Ordering::SeqCst)
            && !(is_old && reported)
            && (d.sandbox_id.is_some() || boot.is_some_and(|b| b.enabled) || d.provision_deadline.is_some())
        {
            prov.broken_rule
                .lock()
                .unwrap()
                .push("a failed row holds a sandbox, a boot or a deadline".into());
        }
    }
    flaky.store(false, Ordering::SeqCst);
    prov.flaky.store(false, Ordering::SeqCst);
    for kind in unsettled.into_inner().unwrap() {
        jobs::settle_reaped_job(w.repo.as_ref(), w.events.as_ref(), abandoned(kind)).await;
    }
    is_older(&w, 60);
    let now = Utc::now();
    for hours in 1..=8 {
        all_passes(&w, now + Duration::hours(hours)).await;
    }
    for _ in 0..8 {
        tokio::time::sleep(std::time::Duration::from_secs(700)).await;
        for file in w.first_data.claim(120, 4).await.unwrap() {
            crate::uploads::store(&w.ctx, file).await;
        }
    }
    let twice: Vec<_> = paid.lock().unwrap().iter().filter(|(_, times)| **times > 1).map(|(root, times)| format!("{root} paid {times} times")).collect();
    prov.broken_rule.lock().unwrap().extend(twice);
    let kept = w.first_data.kept_for(&[seal()]).await.unwrap();
    if row(&w).await.agent_id.is_some() && kept.iter().any(|root| w.first_data.is_stored(*root) != Some(true)) {
        prov.broken_rule.lock().unwrap().push("a minted agent's data never reached the storage".into());
    }
    let d = row(&w).await;
    prov.say(format!(
        "at rest: phase={:?} storage={} mint={} container={:?} sandbox={:?} deadline={}",
        d.phase,
        d.storage_stage.state_tag(),
        d.mint_stage.state_tag(),
        d.container_stage,
        d.sandbox_id,
        d.provision_deadline.is_some()
    ));
    let mut leaks = Vec::new();
    for (id, b) in prov.boxes.lock().unwrap().iter() {
        if b.state == "started" {
            let class = if !journaled.lock().unwrap().contains(id) {
                KNOWN_LEAK
            } else {
                "UNEXPLAINED"
            };
            leaks.push(format!(
                "{class} (row holds it: {}, container {})",
                d.sandbox_id.as_deref() == Some(id.as_str()),
                d.container_stage.state_tag()
            ));
        }
    }
    let has_copy = d.i_data.iter().any(|a| !a.ciphertext.is_empty());
    let is_minted = !w.chain.seal_to_agent.lock().unwrap().is_empty();
    let is_there = landed.load(Ordering::SeqCst) || !kept.is_empty();
    let is_lost = !has_copy && !(is_minted && is_there);
    let mut stuck = None;
    let running_before = d.clone();
    for action in ["retry", "reset"] {
        let d = row(&w).await;
        let res = if action == "retry" {
            retry_job(&w).await
        } else {
            jobs::run(&w.ctx, reset()).await
        };
        prov.say(format!("owner's {action}: {:?} (i_data entries {})", res.map_err(|e| e.to_string()), d.i_data.len()));
    }
    let d = row(&w).await;
    let up = d.sandbox_id.as_ref().is_some_and(|sb| {
        prov.boxes
            .lock()
            .unwrap()
            .get(sb)
            .is_some_and(|b| b.state == "started")
    }) && !d.storage_stage.is_failed()
        && matches!(d.mint_stage, StageStatus::Confirmed { .. });
    if !up && !is_lost {
        stuck = Some(format!(
            "from {:?}/{}/{}/{} to {:?}/{}/{}/{}",
            running_before.phase,
            running_before.storage_stage.state_tag(),
            running_before.mint_stage.state_tag(),
            running_before.container_stage.state_tag(),
            d.phase,
            d.storage_stage.state_tag(),
            d.mint_stage.state_tag(),
            d.container_stage.state_tag()
        ));
    }
    let broken = prov.broken_rule.lock().unwrap().clone();
    let log = prov.log.lock().unwrap().clone();
    Outcome {
        leaks,
        broken,
        stuck,
        log,
    }
}

const KNOWN_LEAK: &str = "accepted create never recorded";

#[tokio::test(start_paused = true)]
async fn random_histories_keep_the_rule_and_leave_a_way_back() {
    let read = |name: &str, or: u64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or);
    let (from, n) = (read("FROM", 1), read("HISTORIES", 400));
    let mut wrong: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut first = Vec::new();
    for seed in from..from + n {
        let o = history(seed).await;
        let leaks = o.leaks.into_iter().filter(|l| !l.starts_with(KNOWN_LEAK));
        let stuck = o.stuck.into_iter().map(|s| format!("not back after a retry and a reset: {s}"));
        for what in leaks.chain(o.broken).chain(stuck) {
            let kind = what.split("sb-").next().unwrap_or_default().to_string();
            let seen = wrong.entry(kind).or_insert((0, seed));
            seen.0 += 1;
            if seen.0 == 1 && first.len() < 400 {
                first.push(format!("seed {seed}: {what}"));
                first.extend(o.log.iter().map(|l| format!("    {l}")));
            }
        }
    }
    assert!(wrong.is_empty(), "{n} histories: {wrong:#?}\n{}", first.join("\n"));
}
