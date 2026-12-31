use super::*;
use alloy::primitives::{keccak256, Address, B256, U256};
use attestor_shared::commits::{AgentCommit, InMemoryCommitStore, KnownBoot, Submitted};
use attestor_shared::mocks::{InMemoryDeploymentRepo, InMemoryEventBus};
use attestor_shared::sim_chain::{Sim, World, GWEI, OG};
use attestor_shared::wallet::{Sent, WalletBook};
use attestor_shared::{IntelligentData, MintParams};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;
use tokio::task::JoinHandle;
use tokio::time::{sleep, Instant};

const OWNER: Address = Address::repeat_byte(0x0e);
const BOOT: [u8; 32] = [1; 32];

fn seal(n: usize) -> B256 {
    B256::from(U256::from(n + 1))
}

fn id(n: usize) -> U256 {
    U256::from(n)
}

fn description() -> String {
    json!({ "role": "p" }).to_string()
}

fn entries(name: &str) -> Vec<IntelligentData> {
    vec![IntelligentData {
        description: description(),
        data_hash: keccak256(name.as_bytes()),
    }]
}

fn version(name: &str) -> B256 {
    version_of(&entries(name))
}

fn save_from(n: usize, from: &str, to: &str, last: bool, block: u64) -> AgentCommit {
    let to = &entries(to)[0];
    AgentCommit::parse(
        &json!({
            "v": 1, "seal_id": seal(n), "agent_id": n.to_string(), "base": version(from), "block": block,
            "entries": [{"description": to.description, "hash": to.data_hash}],
            "sealed_keys": ["0xaabb"], "files": [], "last": last,
        })
        .to_string(),
    )
    .unwrap()
}

fn save(n: usize, from: &str, to: &str) -> AgentCommit {
    save_from(n, from, to, false, 0)
}

fn minutes(n: u64) -> Duration {
    Duration::from_secs(60 * n)
}

fn mint_of(n: usize) -> MintParams {
    MintParams {
        to: OWNER,
        agent_uri: String::new(),
        metadata: vec![],
        intelligent_datas: entries("m"),
        sealed_keys: vec![vec![1u8].into()],
        agent_seal: OWNER,
        seal_id: seal(n),
    }
}

struct Net {
    sim: Sim,
    store: Arc<InMemoryCommitStore>,
    agents: usize,
}

impl Net {
    fn new(agents: usize, nodes: usize, set: impl FnOnce(&mut World)) -> Self {
        let sim = Sim::new(nodes, Duration::from_secs(1));
        let store = InMemoryCommitStore::new();
        sim.set(|w| {
            w.change(|s| {
                for n in 0..agents {
                    s.entries
                        .insert(id(n), vec![(description(), keccak256(b"a"))]);
                }
            });
            set(w);
        });
        for n in 0..agents {
            store.know(seal(n), running());
        }
        Self { sim, store, agents }
    }

    fn work(&self, prices: (u64, u64)) -> JoinHandle<()> {
        self.work_with(self.sim.client(prices))
    }

    fn work_with(&self, chain: Arc<dyn ChainClient>) -> JoinHandle<()> {
        tokio::spawn(run(
            chain,
            self.store.clone(),
            Arc::new(InMemoryDeploymentRepo::default()),
            Arc::new(InMemoryEventBus::new()),
            "w".into(),
        ))
    }

    async fn hand_in(&self, c: &AgentCommit) -> i64 {
        match self
            .store
            .submit(c, BOOT, OWNER, clock::now())
            .await
            .unwrap()
        {
            Submitted::Open(number) => number,
            other => panic!("{other:?}"),
        }
    }

    async fn everybody_saves(&self) {
        for n in 0..self.agents {
            self.hand_in(&save(n, "a", "b")).await;
        }
    }

    async fn all_settled_within(&self, limit: Duration) -> Duration {
        let from = Instant::now();
        while self.store.waiting(clock::now()).await.unwrap().commits > 0 {
            sleep(Duration::from_secs(1)).await;
            assert!(
                from.elapsed() < limit,
                "{:?} are open after {limit:?}",
                self.store.waiting(clock::now()).await
            );
        }
        from.elapsed()
    }

    async fn outcome(&self, n: usize, number: i64) -> Option<Outcome> {
        self.store.outcome(seal(n), number).await.unwrap()
    }

    fn on_chain(&self, n: usize) -> B256 {
        self.sim.set(|w| {
            let live: Vec<_> = w.state().entries[&id(n)]
                .iter()
                .map(|(d, h)| IntelligentData {
                    description: d.clone(),
                    data_hash: *h,
                })
                .collect();
            version_of(&live)
        })
    }

    fn all_are_at(&self, name: &str) {
        for n in 0..self.agents {
            assert_eq!(self.on_chain(n), version(name), "agent {n}");
        }
    }

    fn mined(&self, what: &str) -> usize {
        self.sim.set(|w| w.mined(what))
    }

    async fn each_save_was_paid_once(&self, saves: usize) {
        assert_eq!((self.mined("update"), self.mined("empty")), (saves, 0));
        let counted = self.store.waiting(clock::now()).await.unwrap().saves_today;
        assert_eq!(counted, saves as i64);
    }
}

fn running() -> KnownBoot {
    KnownBoot {
        current: Some(BOOT),
        ..KnownBoot::default()
    }
}

fn gone() -> KnownBoot {
    KnownBoot {
        closed: Some((BOOT, clock::now())),
        ..KnownBoot::default()
    }
}

fn any_node(seed: u64) -> impl Fn(&str, usize) -> usize + Send + Sync {
    move |_, turn| {
        let mut x = (turn as u64 + 1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(seed * 7919);
        x ^= x >> 29;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((x >> 40) % 2) as usize
    }
}

#[tokio::test(start_paused = true)]
async fn all_is_well() {
    let net = Net::new(40, 2, |w| w.suggested = 2 * GWEI);
    let _work = net.work((2, 10));
    net.everybody_saves().await;
    net.all_settled_within(minutes(2)).await;
    net.all_are_at("b");
    net.each_save_was_paid_once(40).await;
    assert_eq!(net.sim.set(|w| w.dearest()), 2);
}

#[tokio::test(start_paused = true)]
async fn a_price_the_chain_does_not_take_is_raised_and_nothing_is_paid_twice() {
    for (agents, workers) in [(1, 1), (8, 1), (24, 1), (24, 2)] {
        let net = Net::new(agents, 1, |w| {
            w.balance = 29 * OG + OG / 2;
            w.suggested = 2000 * GWEI;
            w.min_tip = 1500 * GWEI;
        });
        let work: Vec<_> = (0..workers).map(|_| net.work((1000, 2000))).collect();
        net.everybody_saves().await;
        net.all_settled_within(minutes(12)).await;
        net.all_are_at("b");
        net.each_save_was_paid_once(agents).await;
        assert_eq!(
            net.sim.set(|w| w.dearest()),
            2000,
            "what the nodes recommend"
        );
        sleep(minutes(60)).await;
        net.each_save_was_paid_once(agents).await;
        work.iter().for_each(JoinHandle::abort);
    }
}

#[tokio::test(start_paused = true)]
async fn a_chain_that_stands_still_costs_nothing_more() {
    for (agents, still) in [(1, 30), (8, 5), (24, 60)] {
        let net = Net::new(agents, 1, |w| {
            w.balance = 29 * OG + OG / 2;
            w.suggested = 2000 * GWEI;
            w.min_tip = 900 * GWEI;
        });
        let work = net.work((1000, 2000));
        net.sim.set(|w| w.producing = false);
        net.everybody_saves().await;
        sleep(minutes(still)).await;
        net.sim.set(|w| w.producing = true);
        net.all_settled_within(minutes(5)).await;
        net.all_are_at("b");
        net.each_save_was_paid_once(agents).await;
        assert_eq!(
            net.sim.set(|w| w.dearest()),
            1000,
            "no blocks say nothing about the price"
        );
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn what_else_the_wallet_sends_gets_there_too() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 2000 * GWEI;
        w.min_tip = 1500 * GWEI;
    });
    let chain = net.sim.client((1000, 2000));
    let _work = net.work_with(chain.clone());
    net.hand_in(&save(0, "a", "b")).await;
    sleep(Duration::from_secs(5)).await;
    let uri = chain
        .set_agent_uri(id(1), "https://cards/1.json".into())
        .await
        .unwrap();
    let mint = chain.register_with_seal(mint_of(77)).await.unwrap();
    let receipt = chain.wait_receipt(mint).await.unwrap();
    assert!(receipt.success);
    assert_ne!(receipt.tx_hash, mint, "it was sent again at a higher price");
    net.all_settled_within(minutes(5)).await;
    assert_eq!(
        net.sim.set(|w| w.state().uris[&id(1)].clone()),
        "https://cards/1.json"
    );
    assert!(net.sim.set(|w| w.state().minted.contains_key(&seal(77))));
    for tx in [uri, mint] {
        assert!(
            matches!(chain.transaction_outcome(tx).await.unwrap(), TransactionOutcome::Mined(r) if r.success)
        );
    }
    assert_eq!(
        (
            net.mined("mint"),
            net.mined("setAgentURI"),
            net.mined("empty")
        ),
        (1, 1, 0)
    );
}

#[tokio::test(start_paused = true)]
async fn the_chain_may_not_cost_whatever_it_likes() {
    let net = Net::new(3, 1, |w| {
        w.suggested = 1000 * GWEI;
        w.min_tip = 3500 * GWEI;
        w.balance = 100 * OG;
    });
    let _work = net.work((1000, 2000));
    net.everybody_saves().await;
    sleep(minutes(180)).await;
    assert_eq!(net.sim.set(|w| w.mined.len()), 0);
    let offered = net.sim.set(|w| {
        w.sent
            .iter()
            .map(|(_, _, tx, _)| tx.tip / GWEI)
            .max()
            .unwrap()
    });
    assert_eq!(offered, 3000, "three times what the nodes recommend");
    let sent = net.sim.set(|w| {
        w.sent
            .iter()
            .map(|(_, _, tx, _)| tx.hash)
            .collect::<std::collections::HashSet<_>>()
            .len()
    });
    assert!(
        sent <= 3 * 7,
        "{sent} different transactions for three saves"
    );
    net.sim.set(|w| w.min_tip = 900 * GWEI);
    net.all_settled_within(minutes(2)).await;
    net.each_save_was_paid_once(3).await;
}

#[tokio::test(start_paused = true)]
async fn a_pause_of_the_contract_costs_no_save() {
    let net = Net::new(2, 1, |w| w.paused = true);
    net.store.know(seal(0), gone());
    net.hand_in(&save_from(0, "a", "b", true, 0)).await;
    net.hand_in(&save(1, "a", "b")).await;
    let _work = net.work((2, 10));
    sleep(minutes(20)).await;
    assert_eq!(
        (net.outcome(0, 1).await, net.outcome(1, 1).await),
        (None, None)
    );
    net.sim.set(|w| w.paused = false);
    net.all_settled_within(minutes(3)).await;
    net.all_are_at("b");
}

#[tokio::test(start_paused = true)]
async fn the_first_save_does_not_believe_a_node_that_is_behind() {
    for sticky in [true, false] {
        let net = Net::new(1, 2, |_| {});
        sleep(minutes(2)).await;
        let block = net.sim.set(|w| {
            w.change(|s| {
                s.entries
                    .insert(id(0), vec![(description(), keccak256(b"a2"))]);
            });
            w.blocks.len() as u64 - 1
        });
        sleep(Duration::from_secs(20)).await;
        net.sim.set(|w| {
            w.behind[0] = 30;
            if sticky {
                w.pick = Some(Arc::new(|_, _| 0));
            }
        });
        net.store.know(seal(0), gone());
        net.hand_in(&save_from(0, "a2", "b", true, block)).await;
        let work = net.work((2, 10));
        sleep(minutes(1)).await;
        net.sim.set(|w| w.behind[0] = 0);
        net.all_settled_within(minutes(5)).await;
        net.all_are_at("b");
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn an_older_save_never_lands_on_a_newer_one() {
    for seed in 1..=8u64 {
        let agents = 6;
        let net = Net::new(agents, 2, |w| {
            w.cut_off[0] = seed != 1;
            w.suggested = 4 * GWEI;
            w.pick = Some(Arc::new(any_node(seed)));
        });
        let work = net.work((4, 10));
        let mut tasks = vec![];
        for n in 0..agents {
            let store = net.store.clone();
            tasks.push(tokio::spawn(async move {
                let until = Instant::now() + minutes(120);
                let mut k = 0;
                while Instant::now() < until {
                    sleep(Duration::from_secs(300 + 37 * n as u64)).await;
                    let from = if k == 0 { "a".into() } else { format!("v{k}") };
                    k += 1;
                    let c = save(n, &from, &format!("v{k}"));
                    let number = loop {
                        match store.submit(&c, BOOT, OWNER, clock::now()).await.unwrap() {
                            Submitted::Open(number) => break number,
                            Submitted::TooSoon { .. } => sleep(minutes(1)).await,
                            other => panic!("{other:?}"),
                        }
                    };
                    let done = loop {
                        if let Some(outcome) = store.outcome(seal(n), number).await.unwrap() {
                            break outcome;
                        }
                        sleep(Duration::from_secs(1)).await;
                    };
                    assert!(
                        matches!(done, Outcome::Done { .. }),
                        "agent {n}, save {k}: {done:?}"
                    );
                }
                k
            }));
        }
        let mut made = vec![];
        for task in tasks {
            made.push(task.await.unwrap());
        }
        net.sim.set(|w| w.connect(0));
        sleep(minutes(30)).await;
        for (n, k) in made.iter().enumerate() {
            let landed: Vec<B256> = net.sim.set(|w| {
                w.history
                    .iter()
                    .filter(|h| h.0 == id(n))
                    .map(|h| h.1)
                    .collect()
            });
            let expected: Vec<_> = (1..=*k).map(|k| version(&format!("v{k}"))).collect();
            assert_eq!(
                landed, expected,
                "seed {seed}, agent {n}: each once and in order"
            );
        }
        assert_eq!(net.mined("empty"), 0);
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn mints_beside_saves() {
    for gossip in [0, 500] {
        let agents = 60;
        let net = Net::new(agents, 2, |w| {
            w.gossip = Duration::from_millis(gossip);
            w.suggested = 4 * GWEI;
            w.pick = Some(Arc::new(any_node(3)));
        });
        let chain = net.sim.client((4, 10));
        let work = net.work_with(chain.clone());
        let store = net.store.clone();
        let saves = tokio::spawn(async move {
            for round in 0..6 {
                for n in 0..agents {
                    let from = if round == 0 {
                        "a".into()
                    } else {
                        format!("r{round}")
                    };
                    let c = save(n, &from, &format!("r{}", round + 1));
                    while !matches!(
                        store.submit(&c, BOOT, OWNER, clock::now()).await.unwrap(),
                        Submitted::Open(_)
                    ) {
                        sleep(Duration::from_secs(5)).await;
                    }
                }
                sleep(minutes(1)).await;
            }
        });
        for n in 0..30 {
            let tx = chain.register_with_seal(mint_of(1000 + n)).await.unwrap();
            assert!(chain.wait_receipt(tx).await.unwrap().success);
            sleep(Duration::from_secs(5)).await;
        }
        saves.await.unwrap();
        net.all_settled_within(minutes(10)).await;
        net.all_are_at("r6");
        assert_eq!(net.sim.set(|w| w.state().minted.len()), 30);
        net.each_save_was_paid_once(6 * agents).await;
        assert_eq!(net.mined("mint"), 30);
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn an_empty_wallet_that_is_filled_hours_later() {
    for (hours, waited_for) in [(3, true), (7, false)] {
        let net = Net::new(24, 1, |w| w.balance = 0);
        for n in 12..24 {
            net.store.know(seal(n), gone());
        }
        let work = net.work((2, 10));
        for n in 0..24 {
            net.hand_in(&save_from(n, "a", "b", n >= 12, 0)).await;
        }
        sleep(minutes(60 * hours)).await;
        net.sim.set(|w| w.balance = OG);
        net.all_settled_within(minutes(5)).await;
        for n in 0..24 {
            let outcome = net.outcome(n, 1).await.unwrap();
            let expected = n >= 12 && waited_for;
            assert_eq!(
                matches!(outcome, Outcome::Done { .. }),
                expected,
                "{n} after {hours} h: {outcome:?}"
            );
            if !expected {
                assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
            }
        }
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn three_hundred_at_once() {
    let net = Net::new(300, 1, |w| w.suggested = 2 * GWEI);
    let _work = net.work((2, 10));
    net.everybody_saves().await;
    let took = net.all_settled_within(minutes(10)).await;
    println!("300 saves at once took {took:?}");
    net.all_are_at("b");
    net.each_save_was_paid_once(300).await;
}

#[tokio::test(start_paused = true)]
async fn what_went_out_unnoticed_is_not_given_up_while_no_node_answers() {
    for (hours, is_settled) in [(1, false), (30, false), (1, true)] {
        let net = Net::new(1, 1, |_| {});
        let work = net.work((4, 10));
        let number = net.hand_in(&save(0, "a", "b")).await;
        while net.sim.set(|w| w.sent.is_empty()) {
            sleep(Duration::from_millis(5)).await;
        }
        work.abort();
        if is_settled {
            sleep(Duration::from_secs(5)).await;
            net.sim.client((4, 10)).tend_wallet(None).await.unwrap();
            assert!(net.sim.book.open().await.unwrap().is_empty());
        }
        net.sim.set(|w| w.down = true);
        let work = net.work((4, 10));
        sleep(minutes(60 * hours)).await;
        assert_eq!(net.outcome(0, number).await, None, "after {hours} h without a node");
        net.sim.set(|w| w.down = false);
        net.all_settled_within(minutes(5)).await;
        assert!(matches!(net.outcome(0, number).await, Some(Outcome::Done { .. })), "after {hours} h");
        net.all_are_at("b");
        assert_eq!(net.mined("update"), 1);
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn what_was_cut_off_while_it_was_sent_is_not_given_up() {
    for (agents, last, hangs) in [(3, false, 45), (4, false, 45), (12, false, 45), (6, true, 45), (6, true, 500)] {
        let net = Net::new(agents, 1, |w| w.writes_hang = true);
        for n in 0..agents {
            net.hand_in(&save_from(n, "a", "b", last, 0)).await;
            if last {
                net.store.know(seal(n), gone());
            }
        }
        let work = net.work((4, 10));
        sleep(minutes(hangs)).await;
        net.sim.set(|w| w.writes_hang = false);
        net.all_settled_within(minutes(10)).await;
        sleep(minutes(30)).await;
        for n in 0..agents {
            let is_there = net.on_chain(n) == version("b");
            let outcome = net.outcome(n, 1).await.unwrap();
            assert_eq!(matches!(outcome, Outcome::Done { .. }), is_there, "{agents} saves, {hangs} min, {n}: {outcome:?}");
        }
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn what_is_out_is_known_without_a_node() {
    let net = Net::new(2, 1, |w| w.producing = false);
    let chain = net.sim.client((4, 10));
    let update = |n: usize, to: &str| Update {
        agent_id: id(n),
        entries: entries(to),
        sealed_keys: save(n, "a", to).sealed_keys,
        base: version("a"),
        owner: OWNER,
        not_before: 0,
    };
    let sent = chain.update_i_data(update(0, "b")).await.unwrap();
    net.sim.set(|w| w.down = true);
    assert_eq!(chain.update_out(&update(0, "b")).await.unwrap(), Some(sent));
    assert_eq!(chain.update_out(&update(0, "c")).await.unwrap(), None);
    assert_eq!(chain.update_out(&update(1, "b")).await.unwrap(), None);
    let open = net.sim.book.all().remove(0);
    for over in [Sent { void: true, ..open.clone() }, Sent { settled_at: Some(clock::now()), ..open }] {
        net.sim.book.write(&over).await.unwrap();
        assert_eq!(chain.update_out(&update(0, "b")).await.unwrap(), None);
    }
}

#[tokio::test(start_paused = true)]
async fn old_calls_that_are_open_again_are_not_taken_for_a_new_save() {
    for what in ["the chain has gone back", "it has caught up", "the book is from a backup"] {
        let net = Net::new(1, 1, |_| {});
        let work = net.work((4, 10));
        for (from, to) in [("a", "b"), ("b", "c")] {
            net.hand_in(&save(0, from, to)).await;
            net.all_settled_within(minutes(5)).await;
        }
        sleep(minutes(5)).await;
        if what == "the book is from a backup" {
            for sent in net.sim.book.all() {
                net.sim.book.write(&Sent { settled_at: None, settled_block: None, ..sent }).await.unwrap();
            }
        } else {
            net.sim.set(|w| {
                let first = w.blocks.iter().position(|b| b.nonce > 0).unwrap();
                let before = w.blocks[first - 1].clone();
                w.blocks.iter_mut().skip(first).for_each(|b| *b = before.clone());
                w.receipts.clear();
            });
            while net.sim.book.all().iter().all(|s| s.settled_at.is_some()) {
                sleep(Duration::from_millis(100)).await;
            }
            while what == "it has caught up" && net.on_chain(0) != version("c") {
                sleep(Duration::from_millis(100)).await;
            }
        }
        assert!(net.sim.book.all().iter().any(|s| s.settled_at.is_none()), "{what}");
        let number = net.hand_in(&save(0, "c", "b")).await;
        sleep(minutes(10)).await;
        let outcome = net.outcome(0, number).await.unwrap();
        let is_done = matches!(outcome, Outcome::Done { .. });
        assert_eq!(is_done, net.on_chain(0) == version("b"), "{what}: {outcome:?}");
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn workers_that_are_killed_at_any_moment_pay_nothing_twice() {
    for (workers, seed) in [(1, 1), (1, 2), (2, 3), (2, 4)] {
        let (agents, each) = (20, 6);
        let net = Arc::new(Net::new(agents, 1, |w| w.suggested = 4 * GWEI));
        let mut killers = vec![];
        for n in 0..workers {
            let (net, mut rng) = (net.clone(), StdRng::seed_from_u64(seed * 100 + n));
            killers.push(tokio::spawn(async move {
                loop {
                    let work = net.work((4, 10));
                    sleep(Duration::from_millis(rng.gen_range(100..9_000))).await;
                    work.abort();
                    sleep(Duration::from_millis(rng.gen_range(0..3_000))).await;
                }
            }));
        }
        let mut tasks = vec![];
        for n in 0..agents {
            let net = net.clone();
            tasks.push(tokio::spawn(async move {
                for k in 1..=each {
                    let from = if k == 1 {
                        "a".into()
                    } else {
                        format!("v{}", k - 1)
                    };
                    let number = net.hand_in(&save(n, &from, &format!("v{k}"))).await;
                    let outcome = loop {
                        if let Some(outcome) = net.outcome(n, number).await {
                            break outcome;
                        }
                        sleep(Duration::from_secs(1)).await;
                    };
                    assert!(matches!(outcome, Outcome::Done { .. }), "{outcome:?}");
                    sleep(Duration::from_secs(7)).await;
                }
            }));
        }
        for task in tasks {
            tokio::time::timeout(minutes(600), task)
                .await
                .expect("they all end")
                .unwrap();
        }
        killers.iter().for_each(JoinHandle::abort);
        sleep(minutes(5)).await;
        net.all_are_at(&format!("v{each}"));
        assert_eq!(
            (net.mined("update"), net.mined("empty")),
            (agents * each, 0),
            "seed {seed}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn nodes_that_forget_what_was_sent_to_them() {
    let net = Net::new(30, 2, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 5 * GWEI;
    });
    let _work = net.work((4, 10));
    net.everybody_saves().await;
    for _ in 0..20 {
        sleep(Duration::from_secs(7)).await;
        net.sim.set(|w| w.forget_pools());
    }
    net.sim.set(|w| w.min_tip = 0);
    net.all_settled_within(minutes(5)).await;
    net.all_are_at("b");
    net.each_save_was_paid_once(30).await;
}

#[tokio::test(start_paused = true)]
async fn one_that_no_node_takes_does_not_hold_up_the_others_for_ever() {
    let mine = |n: usize| move |input: &[u8]| input.get(4..36) == Some(&B256::from(id(n)).0[..]);
    let net = Net::new(6, 1, |w| {
        w.suggested = 4 * GWEI;
        w.producing = false;
    });
    let _work = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(Duration::from_secs(5)).await;
    for n in 1..6 {
        net.hand_in(&save(n, "a", "b")).await;
    }
    sleep(Duration::from_secs(30)).await;
    let theirs = mine(0);
    net.sim.set(|w| {
        w.refuses = Some(Arc::new(move |tx| {
            (tx.what() == "update" && theirs(&tx.input))
                .then(|| "exceeds block gas limit".to_string())
        }));
        w.forget_pools();
        w.producing = true;
    });
    let from = Instant::now();
    while (1..6).any(|n| net.on_chain(n) != version("b")) {
        sleep(Duration::from_secs(5)).await;
        assert!(from.elapsed() < minutes(25), "the others wait for it");
    }
    assert!(from.elapsed() > minutes(10), "it had its time");
    net.all_settled_within(minutes(60)).await;
    assert!(matches!(net.outcome(0, 1).await, Some(Outcome::Failed(_))));
    assert_eq!((net.mined("update"), net.mined("empty")), (5, 1));
}

fn dearest_offer(net: &Net) -> u128 {
    net.sim
        .set(|w| w.sent.iter().map(|(_, _, tx, _)| tx.tip / GWEI).max().unwrap())
}

#[tokio::test(start_paused = true)]
async fn the_same_save_again_keeps_the_pace_when_it_costs_a_transaction() {
    let net = Net::new(1, 1, |w| w.suggested = 2 * GWEI);
    let _work = net.work((2, 10));
    let c = save(0, "a", "b");
    for _ in 0..40 {
        let number = net.hand_in(&c).await;
        while net.outcome(0, number).await.is_none() {
            sleep(Duration::from_secs(1)).await;
        }
        net.sim.set(|w| {
            w.change(|s| {
                s.entries.insert(id(0), vec![(description(), keccak256(b"a"))]);
            })
        });
        sleep(Duration::from_secs(2)).await;
    }
    let at_once = attestor_shared::commits::AT_ONCE as usize;
    assert_eq!(net.mined("update"), at_once, "somebody puts the chain back each time");
}

#[tokio::test(start_paused = true)]
async fn a_price_that_was_raised_once_falls_again() {
    let net = Net::new(1, 1, |w| {
        w.suggested = 2000 * GWEI;
        w.min_tip = 1500 * GWEI;
    });
    let _work = net.work((1000, 2000));
    let last_paid = || net.sim.set(|w| w.mined.last().unwrap().tip / GWEI);
    net.hand_in(&save(0, "a", "v0")).await;
    net.all_settled_within(minutes(12)).await;
    assert_eq!(last_paid(), 2000);
    net.sim.set(|w| w.min_tip = 900 * GWEI);
    for k in 0..12 {
        sleep(minutes(10)).await;
        net.hand_in(&save(0, &format!("v{k}"), &format!("v{}", k + 1))).await;
        net.all_settled_within(minutes(2)).await;
        assert_eq!(last_paid(), if k < 5 { 2000 } else { 1000 }, "{} minutes later", 10 * (k + 1));
    }
}

#[tokio::test(start_paused = true)]
async fn a_pool_that_is_full_for_a_moment_takes_nobodys_call() {
    let net = Net::new(1, 1, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let chain = net.sim.client((4, 10));
    let _work = net.work_with(chain.clone());
    let card = "https://cards/0.json";
    chain.set_agent_uri(id(0), card.into()).await.unwrap();
    sleep(minutes(14)).await;
    net.sim.set(|w| w.refuses = Some(Arc::new(|_| Some("txpool is full".to_string()))));
    sleep(minutes(4)).await;
    net.sim.set(|w| {
        w.refuses = None;
        w.min_tip = 0;
    });
    sleep(minutes(5)).await;
    assert_eq!(net.sim.set(|w| w.state().uris.get(&id(0)).cloned()).as_deref(), Some(card));
    assert_eq!(net.mined("empty"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_refusal_in_any_words_does_not_block_the_wallet_for_ever() {
    for words in ["computer says no", "tx fee (2 wei) exceeds the configured cap (1 wei)"] {
        let net = Net::new(4, 1, |w| {
            w.suggested = 4 * GWEI;
            let first = B256::from(id(0));
            w.refuses = Some(Arc::new(move |tx| {
                let theirs = tx.what() == "update" && tx.input.get(4..36) == Some(&first.0[..]);
                theirs.then(|| words.to_string())
            }));
        });
        let work = net.work((4, 10));
        net.hand_in(&save(0, "a", "b")).await;
        sleep(Duration::from_secs(5)).await;
        for n in 1..4 {
            net.hand_in(&save(n, "a", "b")).await;
        }
        sleep(minutes(25)).await;
        for n in 1..4 {
            assert_eq!(net.on_chain(n), version("b"), "{words}: agent {n} waits for agent 0");
        }
        sleep(minutes(90)).await;
        let given_up = net.outcome(0, 1).await;
        assert!(matches!(given_up, Some(Outcome::Failed(_))), "{words}: {given_up:?}");
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn at_the_highest_price_too_a_call_nobody_takes_makes_room() {
    let net = Net::new(3, 1, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let chain = net.sim.client((4, 10));
    let _work = net.work_with(chain.clone());
    chain.set_agent_uri(id(0), "https://cards/0.json".into()).await.unwrap();
    sleep(minutes(60)).await;
    assert_eq!(dearest_offer(&net), 12, "three times what the node recommends");
    net.sim.set(|w| {
        w.refuses = Some(Arc::new(|tx| {
            (tx.what() == "setAgentURI").then(|| "exceeds block gas limit".to_string())
        }));
        w.forget_pools();
        w.min_tip = 0;
    });
    for n in 1..3 {
        net.hand_in(&save(n, "a", "b")).await;
    }
    sleep(minutes(25)).await;
    for n in 1..3 {
        assert_eq!(net.on_chain(n), version("b"), "agent {n} waits");
    }
    assert_eq!(net.mined("empty"), 1);
}

#[tokio::test(start_paused = true)]
async fn a_hang_is_met_every_three_minutes() {
    let net = Net::new(1, 1, |w| {
        w.suggested = GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let _work = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(minutes(17)).await;
    assert_eq!(dearest_offer(&net), 12, "4, 5, 6.3, 7.8, 9.8 and then three times the usual price");
}

#[tokio::test(start_paused = true)]
async fn no_more_calls_are_open_than_nodes_take_of_one_sender() {
    let net = Net::new(60, 2, |w| {
        w.slots = Some(16);
        w.answers_only[0] = true;
        w.pick = Some(Arc::new(|_, _| 0));
        w.suggested = 2000 * GWEI;
        w.min_tip = 900 * GWEI;
        w.balance = 10_000 * OG;
        w.producing = false;
    });
    let chain = net.sim.client((1000, 2000));
    let _work = net.work_with(chain.clone());
    net.everybody_saves().await;
    sleep(minutes(25)).await;
    let open = || net.sim.book.all().iter().filter(|s| s.settled_at.is_none()).count();
    assert_eq!(open(), attestor_shared::wallet::MOST_OPEN_SAVES);
    chain.set_agent_uri(id(1), "https://cards/1.json".into()).await.unwrap();
    assert_eq!(open(), attestor_shared::wallet::MOST_OPEN_SAVES + 1, "saves leave room for the rest");
    net.sim.set(|w| w.producing = true);
    net.all_settled_within(minutes(10)).await;
    net.all_are_at("b");
    net.each_save_was_paid_once(60).await;
    assert_eq!(net.sim.set(|w| w.dearest()), 1000, "the price was never the reason");
}

#[tokio::test(start_paused = true)]
async fn a_save_that_reverts_is_paid_and_sent_again() {
    for (reverts, mined) in [(2, 3), (3, 3)] {
        let net = Net::new(1, 1, |w| w.reverts = reverts);
        let work = net.work((2, 10));
        let number = net.hand_in(&save(0, "a", "b")).await;
        net.all_settled_within(minutes(5)).await;
        net.each_save_was_paid_once(mined).await;
        let outcome = net.outcome(0, number).await.unwrap();
        if reverts < mined {
            assert!(matches!(outcome, Outcome::Done { .. }), "{outcome:?}");
            net.all_are_at("b");
        } else {
            assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
            net.all_are_at("a");
        }
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_contract_that_is_back_at_the_old_version_holds_saves_up_and_loses_none() {
    let net = Net::new(2, 1, |w| w.version = "1.4.0".into());
    let _work = net.work((2, 10));
    net.everybody_saves().await;
    sleep(minutes(20)).await;
    assert_eq!(net.sim.set(|w| w.mined.len()), 0);
    net.sim.set(|w| w.version = "1.5.0".into());
    net.all_settled_within(minutes(3)).await;
    net.all_are_at("b");
    net.each_save_was_paid_once(2).await;
}

#[tokio::test(start_paused = true)]
async fn a_call_that_went_out_dear_is_raised_when_the_hour_is_over_too() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 2000 * GWEI;
        w.min_tip = 1500 * GWEI;
    });
    let _work = net.work((1000, 2000));
    net.hand_in(&save(0, "a", "b")).await;
    net.all_settled_within(minutes(6)).await;
    sleep(minutes(58)).await;
    net.sim.set(|w| w.min_tip = 2400 * GWEI);
    net.hand_in(&save(1, "a", "b")).await;
    net.all_settled_within(minutes(30)).await;
    net.all_are_at("b");
    net.each_save_was_paid_once(2).await;
}

#[tokio::test(start_paused = true)]
async fn a_price_has_a_limit_of_its_own_whatever_the_node_recommends() {
    let net = Net::new(4, 1, |w| {
        w.balance = 29 * OG + OG / 2;
        w.suggested = 20_000 * GWEI;
        w.min_tip = 15_000 * GWEI;
    });
    let _work = net.work((1000, 2000));
    net.everybody_saves().await;
    sleep(minutes(60)).await;
    assert_eq!(net.sim.set(|w| w.mined.len()), 0);
    assert_eq!(dearest_offer(&net), 6000, "three times ATTESTOR_MAX_FEE_GWEI");
    net.sim.set(|w| {
        w.suggested = 2000 * GWEI;
        w.min_tip = 900 * GWEI;
    });
    net.all_settled_within(minutes(5)).await;
    net.all_are_at("b");
    net.each_save_was_paid_once(4).await;
}

#[tokio::test(start_paused = true)]
async fn only_what_the_wallet_can_pay_is_made_dearer() {
    let net = Net::new(4, 1, |w| {
        w.balance = 5 * OG + OG / 2;
        w.suggested = 2000 * GWEI;
        w.min_tip = 1500 * GWEI;
    });
    let _work = net.work((1000, 2000));
    net.everybody_saves().await;
    sleep(minutes(5)).await;
    let mined = net.mined("update");
    assert!((1..4).contains(&mined), "{mined}");
    net.sim.set(|w| w.min_tip = 900 * GWEI);
    sleep(minutes(1)).await;
    let paid: Vec<u128> = net.sim.set(|w| w.mined.iter().map(|m| m.tip / GWEI).collect());
    assert_eq!(paid.iter().filter(|tip| **tip == 1000).count(), 4 - mined, "{paid:?}");
    net.all_are_at("b");
}

#[tokio::test(start_paused = true)]
async fn the_way_out_by_hand_works_while_a_node_has_the_call() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let _work = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(minutes(30)).await;
    let first = || net.sim.set(|w| (w.pools[0][&0].what(), w.pools[0][&0].tip / GWEI));
    assert_eq!(first(), ("update", 12), "it hangs at the highest price");
    give_up_by_hand(&net).await.unwrap();
    sleep(minutes(1)).await;
    assert_eq!(first(), ("empty", 15));
    net.hand_in(&save(1, "a", "b")).await;
    net.sim.set(|w| w.min_tip = 0);
    sleep(minutes(15)).await;
    net.all_settled_within(minutes(1)).await;
    net.all_are_at("b");
    assert_eq!((net.mined("empty"), net.mined("update")), (1, 2), "what had to give way is sent again");
    let dearest = net.sim.set(|w| w.mined.iter().filter(|m| m.what == "update").map(|m| m.tip / GWEI).max());
    assert_eq!(dearest, Some(4), "what the empty one cost is no price for the others");
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_refuses_everything_for_nearly_an_hour_costs_no_call() {
    let net = Net::new(1, 1, |w| w.suggested = 4 * GWEI);
    let chain = net.sim.client((4, 10));
    net.sim.set(|w| w.refuses = Some(Arc::new(|_| Some("upstream request timeout".to_string()))));
    let _work = net.work_with(chain.clone());
    let card = "https://cards/0.json";
    chain.set_agent_uri(id(0), card.into()).await.unwrap();
    sleep(minutes(59)).await;
    net.sim.set(|w| w.refuses = None);
    sleep(minutes(1)).await;
    assert_eq!(net.sim.set(|w| w.state().uris.get(&id(0)).cloned()).as_deref(), Some(card));
    assert_eq!(net.mined("empty"), 0);
}

fn troubles() -> u64 {
    std::env::var("TROUBLES").ok().and_then(|n| n.parse().ok()).unwrap_or(6)
}

fn trouble(w: &mut World, rng: &mut StdRng, agents: usize) -> String {
    let node = rng.gen_range(0..w.pools.len());
    match rng.gen_range(0..14) {
        13 => {
            w.writes_hang = !w.writes_hang;
            format!("no answer to what is sent: {}", w.writes_hang)
        }
        11 => {
            w.suggested = [1, 4, 9, 40][rng.gen_range(0..4)] * GWEI;
            format!("the nodes recommend {} gwei", w.suggested / GWEI)
        }
        12 => {
            w.slots = if w.slots.is_some() { None } else { Some(16) };
            w.answers_only[node] = !w.answers_only[node];
            format!("node {node} hands nothing on: {}", w.answers_only[node])
        }
        0 => {
            w.behind[node] = [0, 3, 40, 700][rng.gen_range(0..4)];
            format!("node {node} is {} blocks behind", w.behind[node])
        }
        1 if w.cut_off[node] => {
            w.connect(node);
            format!("node {node} has peers again")
        }
        1 => {
            w.cut_off[node] = true;
            format!("node {node} has no peers")
        }
        2 => {
            w.forget_pools();
            "the nodes forget what was sent".into()
        }
        3 => {
            w.min_tip = [0, 3, 6, 11, 30][rng.gen_range(0..5)] * GWEI;
            format!("the chain wants {} gwei", w.min_tip / GWEI)
        }
        4 => {
            w.producing = !w.producing;
            format!("the chain moves: {}", w.producing)
        }
        5 if w.refuses.is_some() => {
            w.refuses = None;
            "the nodes take everything".into()
        }
        5 => {
            let words = ["computer says no", "txpool is full", "exceeds block gas limit"][rng.gen_range(0..3)];
            let whose = rng.gen_bool(0.6).then(|| B256::from(id(rng.gen_range(0..agents))));
            w.refuses = Some(Arc::new(move |tx| {
                let refused = whose.is_none_or(|a| tx.input.get(4..36) == Some(&a.0[..]));
                refused.then(|| words.to_string())
            }));
            format!("the nodes say {words:?} to {whose:?}")
        }
        6 => {
            w.balance = [0, OG / 150, OG / 60, OG / 20, OG, 1000 * OG][rng.gen_range(0..6)];
            format!("the wallet has {} wei", w.balance)
        }
        7 => {
            w.paused = !w.paused;
            format!("AgenticID is paused: {}", w.paused)
        }
        8 => {
            w.answers_lost = rng.gen_range(1..5);
            format!("{} answers get lost", w.answers_lost)
        }
        9 => {
            w.version = ["1.4.0", "1.5.0"][rng.gen_range(0..2)].into();
            format!("AgenticID is at {}", w.version)
        }
        _ => {
            w.reverts = rng.gen_range(1..5);
            format!("{} updates revert", w.reverts)
        }
    }
}

fn all_is_well_again(w: &mut World) {
    for node in 0..w.pools.len() {
        w.behind[node] = 0;
        if w.cut_off[node] {
            w.connect(node);
        }
    }
    (w.min_tip, w.balance, w.producing, w.paused) = (3 * GWEI, 1000 * OG, true, false);
    (w.refuses, w.answers_lost, w.reverts, w.version) = (None, 0, 0, "1.5.0".into());
    (w.suggested, w.slots, w.answers_only) = (4 * GWEI, None, vec![false; w.pools.len()]);
    w.writes_hang = false;
}

async fn give_up_by_hand(net: &Net) -> Option<Sent> {
    let first = net.sim.book.all().into_iter().find(|s| s.settled_at.is_none())?;
    let marked = Sent { void: true, ..first };
    net.sim.book.write(&marked).await.unwrap();
    Some(marked)
}

fn nth_save(k: usize) -> String {
    if k == 0 { "a".into() } else { format!("v{k}") }
}

async fn a_container(net: Arc<Net>, n: usize, seed: u64, until: Instant) -> Vec<B256> {
    let mut rng = StdRng::seed_from_u64(seed * 1000 + n as u64);
    let (mut made, mut on_chain, mut landed) = (0, 0, vec![]);
    while Instant::now() < until {
        sleep(Duration::from_secs(rng.gen_range(20..1200))).await;
        let next = match rng.gen_range(0..3) {
            0 => rng.gen_range(0..=made),
            _ => {
                made += 1;
                made
            }
        };
        let c = save(n, &nth_save(on_chain), &nth_save(next));
        let number = loop {
            match net.store.submit(&c, BOOT, OWNER, clock::now()).await.unwrap() {
                Submitted::Open(number) => break number,
                Submitted::TooSoon { .. } => sleep(minutes(1)).await,
                other => panic!("{other:?}"),
            }
        };
        let outcome = loop {
            match net.outcome(n, number).await {
                Some(outcome) => break outcome,
                None => sleep(Duration::from_secs(1)).await,
            }
        };
        let live = net.on_chain(n);
        let before = std::mem::replace(&mut on_chain, (0..=made).find(|k| version(&nth_save(*k)) == live).unwrap());
        if matches!(outcome, Outcome::Done { .. }) {
            assert_eq!(on_chain, next, "agent {n}: it is told as saved, and it is not");
            landed.extend((before != next).then_some(live));
        } else {
            assert_eq!(on_chain, before, "agent {n}: {outcome:?}, and the chain has moved");
        }
    }
    landed
}

async fn cards(sim: Sim, agent: usize, seed: u64, until: Instant) -> (Option<String>, Vec<String>) {
    let (chain, mut rng) = (sim.client((4, 10)), StdRng::seed_from_u64(seed + 99));
    let (mut newest, mut unclear) = (None, vec![]);
    while Instant::now() < until {
        sleep(Duration::from_secs(rng.gen_range(60..1800))).await;
        let card = format!("https://cards/{}.json", rng.gen::<u32>());
        match chain.set_agent_uri(id(agent), card.clone()).await {
            Ok(_) => (newest, unclear) = (Some(card), vec![]),
            Err(_) => unclear.push(card),
        }
    }
    (newest, unclear)
}

#[tokio::test(start_paused = true)]
async fn whatever_happens_every_save_lands_once_or_not_at_all_and_nothing_stays_stuck() {
    for seed in 1..=troubles() {
        let mut rng = StdRng::seed_from_u64(seed);
        let agents = 10;
        let net = Arc::new(Net::new(agents, 2, |w| {
            w.suggested = 4 * GWEI;
            w.min_tip = 3 * GWEI;
            w.gossip = Duration::from_millis(300);
            w.pick = Some(Arc::new(any_node(seed)));
        }));
        let until = Instant::now() + minutes(240);
        let containers: Vec<_> = (0..agents)
            .map(|n| tokio::spawn(a_container(net.clone(), n, seed, until)))
            .collect();
        let card = tokio::spawn(cards(net.sim.clone(), agents, seed, until));
        let mut works = vec![net.work((4, 10))];
        let (mut said, mut kills) = (vec![], 0);
        while Instant::now() < until {
            sleep(Duration::from_secs(rng.gen_range(5..600))).await;
            if rng.gen_bool(0.2) {
                works.drain(..).for_each(|work| work.abort());
                let away = if rng.gen_bool(0.3) { rng.gen_range(1..60) } else { 0 };
                sleep(minutes(away)).await;
                works.extend((0..rng.gen_range(1..3)).map(|_| net.work((4, 10))));
                said.push(format!("{} workers start anew after {away} minutes", works.len()));
                kills += 1;
            } else if rng.gen_bool(0.1) {
                let given_up = give_up_by_hand(&net).await;
                said.extend(given_up.map(|s| format!("nonce {} ({}) is given up by hand", s.nonce, s.what)));
            } else {
                said.push(net.sim.set(|w| trouble(w, &mut rng, agents)));
            }
        }
        net.sim.set(all_is_well_again);
        let context = || format!("seed {seed}: {said:#?}");
        let mut made = vec![];
        for container in containers {
            let made_by = tokio::time::timeout(minutes(120), container).await;
            made.push(made_by.unwrap_or_else(|_| panic!("a save is stuck, {}", context())).unwrap());
        }
        let (newest_card, unclear) = tokio::time::timeout(minutes(60), card).await.unwrap().unwrap();
        sleep(minutes(45)).await;
        if net.mined("empty") == 0 {
            let there = net.sim.set(|w| w.state().uris.get(&id(agents)).cloned());
            assert!(there == newest_card || unclear.iter().any(|c| Some(c) == there.as_ref()), "{there:?}, {}", context());
        }
        let open = net.sim.book.all().into_iter().filter(|s| s.settled_at.is_none()).count();
        assert_eq!(open, 0, "{}", context());
        for (n, told) in made.iter().enumerate() {
            let landed: Vec<B256> = net.sim.set(|w| {
                let theirs = w.history.iter().filter(|(agent, ..)| *agent == id(n));
                theirs.map(|(_, version, _)| *version).collect()
            });
            assert_eq!(&landed, told, "agent {n}: what is on chain is what was told, in its order, {}", context());
        }
        let (mined, dearest) = net.sim.set(|w| {
            let calls = w.mined.iter().filter(|m| m.what != "empty");
            (w.mined("update"), calls.map(|m| m.tip / GWEI).max().unwrap_or(0))
        });
        let counted = net.store.waiting(clock::now()).await.unwrap().saves_today;
        assert!(
            counted + kills * AT_ONCE as i64 >= mined as i64,
            "{mined} were mined and {counted} counted, {}",
            context()
        );
        assert!(dearest <= 30, "{dearest} gwei, {}", context());
        let most = net.sim.set(|w| w.sent.iter().filter(|(_, _, tx, _)| tx.what() != "empty").map(|(_, _, tx, _)| tx.max).max());
        assert!(most.is_none_or(|most| most <= 45 * GWEI), "a fee of {most:?}, {}", context());
        let nonces: Vec<u64> = net.sim.book.all().iter().map(|s| s.nonce).collect();
        assert!(nonces.windows(2).all(|w| w[0] + 1 == w[1]), "{nonces:?}, {}", context());
        works.iter().for_each(JoinHandle::abort);
    }
}

#[tokio::test(start_paused = true)]
async fn neither_the_tip_nor_the_fee_goes_above_the_limit() {
    for (prices, usual, then) in [((1000, 2000), 2000, 2000), ((1000, 2000), 1000, 2000), ((2, 10), 4, 4), ((2, 10), 4, 90)] {
        let net = Net::new(3, 1, |w| {
            w.suggested = usual * GWEI;
            w.min_tip = 1_000_000 * GWEI;
            w.balance = 1_000_000 * OG;
        });
        let work = net.work(prices);
        net.everybody_saves().await;
        sleep(minutes(40)).await;
        net.sim.set(|w| w.suggested = then * GWEI);
        sleep(minutes(40)).await;
        let limit = 3 * u128::from(prices.1) * GWEI;
        let (tip, most) = net.sim.set(|w| {
            let offers = || w.sent.iter().map(|(_, _, tx, _)| tx);
            (offers().map(|tx| tx.tip).max().unwrap(), offers().map(|tx| tx.max).max().unwrap())
        });
        assert!(tip <= limit.min(3 * then * GWEI) && most <= limit, "{prices:?}, {usual}, {then}: {tip}, {most}");
        assert!(tip * 5 >= limit.min(3 * then * GWEI) * 3, "{prices:?}, {usual}, {then}: {tip} is all it offers");
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_network_that_gets_dearer_at_once_is_followed_with_the_fee_as_well() {
    let net = Net::new(1, 1, |w| {
        w.suggested = 1000 * GWEI;
        w.min_tip = 2500 * GWEI;
    });
    let _work = net.work((1000, 2000));
    net.everybody_saves().await;
    sleep(Duration::from_secs(20)).await;
    net.sim.set(|w| w.suggested = 3000 * GWEI);
    net.all_settled_within(minutes(6)).await;
    net.each_save_was_paid_once(1).await;
    let offers: Vec<_> = net.sim.set(|w| w.sent.iter().map(|(_, _, tx, _)| (tx.tip / GWEI, tx.max / GWEI)).collect());
    assert!(offers.iter().all(|(tip, fee)| tip <= fee), "no node takes a tip above the fee: {offers:?}");
}

#[tokio::test(start_paused = true)]
async fn a_price_that_climbs_slowly_is_followed_to_the_limit() {
    for (last, wants) in [(4, 11), (9, 12), (20, 20), (20, 29)] {
        let net = Net::new(3, 1, |w| {
            w.suggested = 2 * GWEI;
            w.min_tip = 1000 * GWEI;
        });
        let work = net.work((2, 10));
        net.hand_in(&save(0, "a", "b")).await;
        sleep(minutes(20)).await;
        for _ in 0..6 {
            net.sim.set(|w| w.suggested = w.suggested * 11 / 10 + GWEI / 100);
            sleep(minutes(5)).await;
        }
        net.sim.set(|w| {
            w.suggested = last * GWEI;
            w.min_tip = wants * GWEI;
        });
        net.hand_in(&save(1, "a", "b")).await;
        sleep(minutes(60)).await;
        let offer = net.sim.set(|w| w.sent.iter().map(|(_, _, tx, _)| (tx.tip / GWEI, tx.max / GWEI)).max());
        assert_eq!(net.mined("update"), 2, "{last} is recommended, {wants} is wanted, {offer:?} was offered");
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn refusals_add_up_though_an_answer_gets_lost_between_two_of_them() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 4 * GWEI;
        w.refuses = Some(Arc::new(|tx| {
            (tx.what() == "update" && tx.nonce == 0).then(|| "exceeds block gas limit".to_string())
        }));
        w.answers_lost = 1;
    });
    let _work = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(Duration::from_secs(10)).await;
    net.hand_in(&save(1, "a", "b")).await;
    let begun = Instant::now();
    for look in 0usize.. {
        if net.on_chain(0) == version("b") && net.on_chain(1) == version("b") {
            break;
        }
        assert!(begun.elapsed() < minutes(90), "one call that nobody takes holds the others up");
        net.sim.set(|w| w.answers_lost = look % 2);
        sleep(Duration::from_secs(30)).await;
    }
    assert_eq!(net.mined("empty"), 1);
}

#[tokio::test(start_paused = true)]
async fn an_empty_one_that_hangs_is_no_price_for_the_others() {
    let net = Net::new(3, 1, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let _work = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(minutes(30)).await;
    give_up_by_hand(&net).await.unwrap();
    sleep(minutes(1)).await;
    net.hand_in(&save(1, "a", "b")).await;
    sleep(minutes(5)).await;
    net.sim.set(|w| w.min_tip = 0);
    sleep(minutes(20)).await;
    net.hand_in(&save(2, "a", "b")).await;
    net.all_settled_within(minutes(2)).await;
    net.all_are_at("b");
    let paid: Vec<u128> = net.sim.set(|w| w.mined.iter().filter(|m| m.what == "update").map(|m| m.tip / GWEI).collect());
    assert!(paid.len() == 3 && paid.iter().all(|tip| *tip <= 6), "{paid:?}");
}

#[tokio::test(start_paused = true)]
async fn one_odd_answer_now_and_then_costs_no_call() {
    for (between, times) in [("no money", 12), ("the node is away", 3), ("no answer to what is sent", 3)] {
        let net = Net::new(1, 1, |w| {
            w.suggested = 4 * GWEI;
            w.min_tip = 1000 * GWEI;
        });
        let chain = net.sim.client((4, 10));
        let work = net.work_with(chain.clone());
        let card = "https://cards/0.json";
        chain.set_agent_uri(id(0), card.into()).await.unwrap();
        sleep(minutes(2)).await;
        for _ in 0..times {
            net.sim.set(|w| {
                w.balance = if between == "no money" { OG / 1000 } else { w.balance };
                (w.down, w.answers_lost) = (false, 0);
                w.refuses = Some(Arc::new(|tx| (tx.what() != "empty").then(|| "upstream request timeout".to_string())));
            });
            sleep(Duration::from_secs(40)).await;
            net.sim.set(|w| {
                w.refuses = None;
                w.down = between == "the node is away";
                w.answers_lost = if between == "no answer to what is sent" { 1 << 20 } else { 0 };
            });
            sleep(minutes(25)).await;
        }
        net.sim.set(|w| {
            (w.down, w.answers_lost) = (false, 0);
            w.balance = 1000 * OG;
            w.min_tip = 0;
        });
        sleep(minutes(10)).await;
        assert_eq!(net.sim.set(|w| w.state().uris.get(&id(0)).cloned()).as_deref(), Some(card), "{between}");
        assert_eq!(net.mined("empty"), 0, "{between}");
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_that_the_book_does_not_know_holds_nobody_up_for_ever() {
    for tip in [1000, 2000] {
        let net = Net::new(4, 1, |w| {
            w.suggested = 2000 * GWEI;
            w.min_tip = 2100 * GWEI;
            w.balance = 100 * OG;
        });
        net.sim.set(|w| {
            let unknown = attestor_shared::sim_chain::PoolTx {
                hash: B256::repeat_byte(0x5d),
                nonce: 0,
                tip: tip * GWEI,
                max: tip * GWEI,
                gas: 300_000,
                to: Address::repeat_byte(0x22),
                input: vec![1u8; 36].into(),
            };
            w.pools[0].insert(0, unknown);
        });
        let work = net.work((1000, 2000));
        net.everybody_saves().await;
        net.all_settled_within(minutes(45)).await;
        net.all_are_at("b");
        assert_eq!((net.mined("empty"), net.mined("update")), (1, 4), "one at {tip} gwei hung there");
        work.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn two_workers_give_a_call_up_once() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let _one = net.work((4, 10));
    let _two = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(minutes(30)).await;
    give_up_by_hand(&net).await.unwrap();
    sleep(minutes(10)).await;
    let taken = net.sim.set(|w| {
        let empty = w.sent.iter().filter(|(_, _, tx, said)| tx.what() == "empty" && said.is_ok());
        empty.map(|(_, _, tx, _)| tx.hash).collect::<std::collections::HashSet<_>>().len()
    });
    assert_eq!(taken, 1);
}

#[tokio::test(start_paused = true)]
async fn an_empty_one_that_hangs_gets_dearer_too() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let _work = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(minutes(1)).await;
    give_up_by_hand(&net).await.unwrap();
    sleep(minutes(1)).await;
    let first = net.sim.book.all()[0].tip;
    net.sim.set(|w| w.min_tip = first + GWEI);
    net.hand_in(&save(1, "a", "b")).await;
    let waited = net.all_settled_within(minutes(20)).await;
    let empty = net.sim.set(|w| w.mined.iter().find(|tx| tx.what == "empty").map(|tx| tx.tip));
    assert!(empty.is_some_and(|tip| tip > first), "{empty:?} after {first}, {waited:?}");
}

#[tokio::test(start_paused = true)]
async fn two_workers_make_nothing_dearer_twice_at_once() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 4 * GWEI;
        w.min_tip = 1000 * GWEI;
    });
    let _one = net.work((4, 10));
    let _two = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    sleep(minutes(20)).await;
    let mut offers: Vec<(u128, Duration)> = vec![];
    net.sim.set(|w| {
        for (at, _, tx, _) in &w.sent {
            if offers.iter().all(|(tip, _)| *tip != tx.tip) {
                offers.push((tx.tip, *at));
            }
        }
    });
    assert!(offers.len() > 3, "{offers:?}");
    let gaps = offers.windows(2).map(|two| two[1].1 - two[0].1);
    assert!(gaps.min().unwrap() > Duration::from_secs(150), "{offers:?}");
}

#[tokio::test(start_paused = true)]
async fn a_lower_setting_counts_at_once() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 40 * GWEI;
        w.min_tip = 100 * GWEI;
    });
    let dear = net.work((40, 100));
    net.hand_in(&save(0, "a", "b")).await;
    net.all_settled_within(minutes(20)).await;
    assert!(dearest_offer(&net) >= 100);
    dear.abort();
    net.sim.set(|w| (w.suggested, w.min_tip) = (4 * GWEI, 0));
    let _work = net.work((4, 10));
    net.hand_in(&save(1, "a", "b")).await;
    net.all_settled_within(minutes(2)).await;
    let paid = net.sim.set(|w| w.mined.last().unwrap().tip / GWEI);
    assert!(paid <= 30, "{paid}");
}

#[tokio::test(start_paused = true)]
async fn a_call_that_is_taken_at_a_higher_price_in_the_end_keeps_its_nonce() {
    let net = Net::new(2, 1, |w| {
        w.suggested = 4 * GWEI;
        w.refuses = Some(Arc::new(|tx| {
            (tx.what() != "empty" && tx.tip < 11 * GWEI).then(|| "the pool does not like it".to_string())
        }));
    });
    let _work = net.work((4, 10));
    net.hand_in(&save(0, "a", "b")).await;
    let waited = net.all_settled_within(minutes(20)).await;
    assert!(waited > minutes(15), "{waited:?}: it proves nothing");
    net.each_save_was_paid_once(1).await;
}
