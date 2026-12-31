use alloy::primitives::{keccak256, Address, B256, U256};
use attestor_shared::commits::version_of;
use attestor_shared::sim_chain::{Sim, World, GWEI, OG};
use attestor_shared::wallet::{Sent, MOST_OPEN, ROOM_WAIT};
use attestor_shared::{
    ChainClient, CloneFromParams, IntelligentData, MintParams, Stuck, TransactionOutcome, Update,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{sleep, Instant};

const OWNER: Address = Address::repeat_byte(0x0e);

fn entries(name: &str) -> Vec<IntelligentData> {
    vec![IntelligentData {
        description: "{}".into(),
        data_hash: keccak256(name.as_bytes()),
    }]
}

fn sim(nodes: usize, set: impl FnOnce(&mut World)) -> Sim {
    let sim = Sim::new(nodes, Duration::from_secs(1));
    sim.set(|w| {
        w.suggested = 4 * GWEI;
        w.change(|s| {
            s.entries
                .insert(U256::from(1), vec![("{}".into(), keccak256(b"a"))]);
        });
        set(w);
    });
    sim
}

async fn update(chain: &Arc<dyn ChainClient>, from: &str, to: &str) -> B256 {
    let update = Update {
        agent_id: U256::from(1),
        entries: entries(to),
        sealed_keys: vec![vec![1u8].into()],
        base: version_of(&entries(from)),
        owner: OWNER,
        not_before: 0,
    };
    chain.update_i_data(update).await.unwrap().tx_hash
}

async fn uri(chain: &Arc<dyn ChainClient>, uri: &str) -> anyhow::Result<B256> {
    chain.set_agent_uri(U256::from(1), uri.into()).await
}

async fn mined(chain: &Arc<dyn ChainClient>, tx: B256) {
    assert!(chain.wait_receipt(tx).await.unwrap().success);
}

fn on_chain(sim: &Sim) -> B256 {
    sim.set(|w| w.state().entries[&U256::from(1)][0].1)
}

fn nonces(sim: &Sim) -> Vec<(u64, bool)> {
    let told = |s: Sent| (s.nonce, s.settled_at.is_some());
    sim.book.all().into_iter().map(told).collect()
}

#[tokio::test(start_paused = true)]
async fn the_same_call_is_sent_once_while_it_is_open() {
    let sim = sim(1, |w| w.producing = false);
    let chain = sim.client((4, 10));
    let first = uri(&chain, "one").await.unwrap();
    assert_eq!(uri(&chain, "one").await.unwrap(), first);
    let other = uri(&chain, "two").await.unwrap();
    assert_ne!(other, first);
    assert_eq!(uri(&chain, "one").await.unwrap(), first);
    assert_eq!(nonces(&sim), [(0, false), (1, false)]);
    sim.set(|w| w.producing = true);
    mined(&chain, first).await;
    mined(&chain, other).await;
    let again = uri(&chain, "one").await.unwrap();
    assert_ne!(again, first, "it is wanted once more");
    mined(&chain, again).await;
    assert_eq!(sim.set(|w| w.mined("setAgentURI")), 3);
}

#[tokio::test(start_paused = true)]
async fn what_was_mined_is_not_taken_for_open_because_a_node_is_behind() {
    let sim = sim(2, |_| {});
    let chain = sim.client((4, 10));
    let mut at = "a";
    for (round, to) in ["b", "a"].into_iter().cycle().take(21).enumerate() {
        let tx = update(&chain, at, to).await;
        mined(&chain, tx).await;
        at = to;
        assert_eq!(on_chain(&sim), keccak256(to.as_bytes()), "round {round}");
        sleep(Duration::from_secs(3)).await;
        sim.set(|w| {
            w.behind[0] = 600;
            w.pick = Some(Arc::new(|method, turn| {
                usize::from(method != "eth_getTransactionCount" || turn % 3 == 0)
            }));
        });
    }
    assert_eq!(sim.set(|w| w.mined("update")), 21);
    sim.set(|w| w.pick = Some(Arc::new(|_, _| 0)));
    chain.tend_wallet(None).await.unwrap();
    assert!(nonces(&sim).iter().all(|(_, settled)| *settled), "{:?}", nonces(&sim));
}

#[tokio::test(start_paused = true)]
async fn a_price_that_is_refused_at_once_is_raised_at_once() {
    for (wanted, paid) in [(7, Some(7)), (12, Some(12)), (13, None)] {
        let sim = sim(1, |w| {
            w.refuses = Some(Arc::new(move |tx| {
                (tx.tip < wanted * GWEI).then(|| "transaction underpriced: tip needed".to_string())
            }));
        });
        let chain = sim.client((4, 10));
        let sent = uri(&chain, "one").await;
        let Some(paid) = paid else {
            assert!(sent.unwrap_err().to_string().contains("underpriced"));
            assert!(nonces(&sim).is_empty(), "nobody has it");
            continue;
        };
        mined(&chain, sent.unwrap()).await;
        let dearest = sim.set(|w| w.dearest());
        assert!(dearest >= paid && dearest <= 12, "{dearest}");
        assert_eq!(sim.set(|w| w.mined.len()), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn an_empty_wallet_leaves_nothing_behind() {
    let sim = sim(1, |w| w.balance = 0);
    let chain = sim.client((4, 10));
    let error = uri(&chain, "one").await.unwrap_err();
    assert!(
        format!("{error:#}").contains("insufficient funds"),
        "{error:#}"
    );
    assert!(nonces(&sim).is_empty());
    sim.set(|w| w.balance = OG);
    let tx = uri(&chain, "one").await.unwrap();
    mined(&chain, tx).await;
    assert_eq!(nonces(&sim), [(0, true)]);
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_is_lost_costs_nothing() {
    for taken in [true, false] {
        let sim = sim(1, |w| {
            w.producing = false;
            w.answers_lost = 1;
        });
        let chain = sim.client((4, 10));
        let tx = uri(&chain, "one").await.unwrap();
        if !taken {
            sim.set(|w| w.forget_pools());
        }
        assert_eq!(uri(&chain, "one").await.unwrap(), tx);
        sim.set(|w| w.producing = true);
        mined(&chain, tx).await;
        sleep(Duration::from_secs(600)).await;
        assert_eq!(sim.set(|w| w.mined.len()), 1);
    }
    let sim = sim(1, |w| w.down = true);
    assert!(uri(&sim.client((4, 10)), "one").await.is_err());
    assert!(nonces(&sim).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_nonce_that_somebody_else_used() {
    let sim = sim(1, |w| w.producing = false);
    let chain = sim.client((4, 10));
    let lost = uri(&chain, "one").await.unwrap();
    sim.set(|w| {
        w.change(|s| s.nonce = 5);
        w.forget_pools();
        w.producing = true;
    });
    let next = uri(&chain, "two").await.unwrap();
    mined(&chain, next).await;
    assert_eq!(nonces(&sim), [(0, true), (5, true)]);
    let outcome = || async { chain.transaction_outcome(lost).await.unwrap() };
    assert!(
        matches!(outcome().await, TransactionOutcome::Pending),
        "a node may be behind"
    );
    sleep(Duration::from_secs(11 * 60)).await;
    assert!(matches!(outcome().await, TransactionOutcome::Unknown));
    assert!(matches!(
        chain
            .transaction_outcome(B256::repeat_byte(1))
            .await
            .unwrap(),
        TransactionOutcome::Unknown
    ));
}

#[tokio::test(start_paused = true)]
async fn a_call_waits_until_there_is_room_for_it() {
    let sim = sim(1, |w| w.producing = false);
    let chain = sim.client((4, 10));
    for n in 0..MOST_OPEN {
        uri(&chain, &format!("card {n}")).await.unwrap();
    }
    let from = Instant::now();
    let error = uri(&chain, "one more").await.unwrap_err().to_string();
    assert!(error.contains("16 transactions of the attestor's wallet are under way"), "{error}");
    assert!(from.elapsed() >= ROOM_WAIT, "{:?}", from.elapsed());
    let waiting = {
        let chain = chain.clone();
        tokio::spawn(async move { uri(&chain, "one more").await })
    };
    sleep(ROOM_WAIT / 2).await;
    sim.set(|w| w.producing = true);
    mined(&chain, waiting.await.unwrap().unwrap()).await;
    assert_eq!(sim.set(|w| w.mined("setAgentURI")), MOST_OPEN + 1);
}

#[tokio::test(start_paused = true)]
async fn many_calls_wait_for_the_same_place_and_none_is_turned_away() {
    let sim = sim(1, |w| w.producing = false);
    let chain = sim.client((4, 10));
    for n in 0..MOST_OPEN {
        uri(&chain, &format!("card {n}")).await.unwrap();
    }
    let waiting: Vec<_> = (0..12)
        .map(|n| {
            let chain = chain.clone();
            tokio::spawn(async move { uri(&chain, &format!("one more {n}")).await })
        })
        .collect();
    sleep(Duration::from_secs(10)).await;
    sim.set(|w| (w.producing, w.most_in_a_block) = (true, Some(1)));
    for one in waiting {
        let tx = one.await.unwrap().unwrap();
        mined(&chain, tx).await;
    }
    assert_eq!(sim.set(|w| w.mined("setAgentURI")), MOST_OPEN + 12);
}

async fn looked_after(chain: &Arc<dyn ChainClient>, mut stuck: Option<Stuck>, minutes: u64) {
    for _ in 0..2 * minutes {
        stuck = chain.tend_wallet(stuck).await.unwrap().stuck;
        sleep(Duration::from_secs(30)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn blocks_that_are_taken_back_leave_no_hole_in_the_nonces() {
    for nodes_keep_it in [true, false] {
        let sim = sim(1, |_| {});
        let chain = sim.client((4, 10));
        sleep(Duration::from_secs(5)).await;
        let before = sim.set(|w| w.blocks.len());
        let first = uri(&chain, "one").await.unwrap();
        mined(&chain, first).await;
        sim.set(|w| {
            let theirs = w.known[&first].clone();
            w.blocks.truncate(before);
            w.receipts.clear();
            w.forget_pools();
            if nodes_keep_it {
                w.pools[0].insert(theirs.nonce, theirs);
            }
        });
        let second = uri(&chain, "two").await.unwrap();
        looked_after(&chain, None, 20).await;
        for tx in [first, second] {
            let outcome = chain.transaction_outcome(tx).await.unwrap();
            assert!(matches!(outcome, TransactionOutcome::Mined(_)), "{nodes_keep_it}: {outcome:?}");
        }
        assert_eq!(nonces(&sim), [(0, true), (1, true)]);
    }
}

#[tokio::test(start_paused = true)]
async fn one_wrong_count_of_a_node_is_not_believed_for_ever() {
    let sim = sim(1, |w| w.producing = false);
    let chain = sim.client((4, 10));
    let first = uri(&chain, "one").await.unwrap();
    sim.set(|w| {
        let there = w.state().clone();
        w.change(|s| s.nonce = 50);
        let wrong = w.blocks.pop().unwrap();
        w.blocks.push(Arc::new(there));
        w.blocks.push(wrong);
    });
    let stuck = chain.tend_wallet(None).await.unwrap().stuck;
    sim.set(|w| {
        w.blocks.pop();
        w.forget_pools();
        w.producing = true;
    });
    looked_after(&chain, stuck, 20).await;
    let outcome = chain.transaction_outcome(first).await.unwrap();
    assert!(matches!(outcome, TransactionOutcome::Mined(_)), "{outcome:?}");
}

#[tokio::test(start_paused = true)]
async fn a_node_that_is_behind_opens_nothing_again() {
    let sim = sim(2, |_| {});
    let chain = sim.client((4, 10));
    for n in 0..4 {
        let tx = uri(&chain, &format!("card {n}")).await.unwrap();
        mined(&chain, tx).await;
    }
    looked_after(&chain, None, 5).await;
    sim.set(|w| w.behind[0] = usize::MAX);
    looked_after(&chain, None, 5).await;
    assert_eq!(nonces(&sim), [(0, true), (1, true), (2, true), (3, true)]);
    assert_eq!(sim.set(|w| w.mined.len()), 4);
}

fn block_from_a_node_behind(by: usize) -> impl FnOnce(&mut World) {
    move |w| {
        w.min_tip = 6 * GWEI;
        w.behind[0] = by;
        w.pick = Some(Arc::new(|method, _| usize::from(method != "eth_blockNumber")));
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_is_settled_in_a_block_that_has_it() {
    let sim = sim(2, block_from_a_node_behind(400));
    let chain = sim.client((6, 10));
    sleep(Duration::from_secs(10 * 60)).await;
    uri(&chain, "one").await.unwrap();
    sleep(Duration::from_secs(5)).await;
    let there = sim.set(|w| w.mined[0].block);
    let mut stuck = None;
    for _ in 0..30 {
        stuck = chain.tend_wallet(stuck).await.unwrap().stuck;
        let settled = sim.book.all()[0].settled_block;
        assert!(settled.is_none_or(|block| block >= there), "{settled:?}, and it is in {there}");
        sleep(Duration::from_secs(30)).await;
        sim.set(|w| w.behind[0] = w.behind[0].saturating_sub(20));
    }
    assert_eq!(nonces(&sim), [(0, true)]);
}

#[tokio::test(start_paused = true)]
async fn a_block_that_was_taken_back_does_not_hide_what_hangs() {
    let sim = sim(2, block_from_a_node_behind(1));
    let chain = sim.client((4, 10));
    sleep(Duration::from_secs(5)).await;
    let first = uri(&chain, "one").await.unwrap();
    uri(&chain, "two").await.unwrap();
    let stuck = chain.tend_wallet(None).await.unwrap().stuck;
    assert_eq!(stuck.unwrap().nonce, 0);
    sim.set(|w| {
        w.producing = false;
        w.change(|s| s.nonce = 1);
    });
    let stuck = chain.tend_wallet(stuck).await.unwrap().stuck;
    assert_eq!(stuck.unwrap().nonce, 1, "the newest block has the first one");
    sim.set(|w| {
        w.change(|s| s.nonce = 0);
        w.producing = true;
    });
    looked_after(&chain, stuck, 20).await;
    let outcome = chain.transaction_outcome(first).await.unwrap();
    assert!(matches!(outcome, TransactionOutcome::Mined(_)), "{outcome:?}");
    assert_eq!(sim.set(|w| w.mined.len()), 2);
}

#[tokio::test(start_paused = true)]
async fn a_node_that_is_behind_does_not_stop_the_clock() {
    let sim = sim(2, |w| {
        w.min_tip = 6 * GWEI;
        w.change(|s| s.nonce = 3);
    });
    let chain = sim.client((4, 10));
    sleep(Duration::from_secs(1100)).await;
    sim.set(|w| w.change(|s| s.nonce = 5));
    sleep(Duration::from_secs(5)).await;
    uri(&chain, "one").await.unwrap();
    sim.set(|w| w.behind[0] = 1000);
    looked_after(&chain, None, 10).await;
    assert_eq!(sim.set(|w| w.mined.len()), 1, "its price was not raised in ten minutes");
}

#[tokio::test(start_paused = true)]
async fn what_the_wallet_still_pays_for_is_reckoned_at_the_price_of_now() {
    let sim = sim(1, |w| {
        w.balance = OG;
        w.refuses = Some(Arc::new(|tx| {
            (tx.tip < 8 * GWEI).then(|| "transaction underpriced".to_string())
        }));
    });
    let chain = sim.client((4, 10));
    let at = |tip: u128, balance: u128| u64::try_from(balance / (tip * GWEI * 750_000)).unwrap();
    assert_eq!(chain.updates_left().await.unwrap(), Some(at(4, OG)));
    let tx = uri(&chain, "one").await.unwrap();
    mined(&chain, tx).await;
    let (tip, balance) = sim.set(|w| (w.dearest(), w.balance));
    assert!(tip >= 8);
    let left = chain.updates_left().await.unwrap().unwrap();
    assert!(left < at(7, balance), "{left}");
    sleep(Duration::from_secs(61 * 60)).await;
    assert_eq!(chain.updates_left().await.unwrap(), Some(at(4, balance)));
}

#[derive(Clone, Copy, Debug)]
enum Way {
    New,
    Clone,
}

async fn mint(chain: &Arc<dyn ChainClient>, way: Way, n: u8) -> anyhow::Result<B256> {
    let (seal_id, key) = (B256::repeat_byte(n), vec![vec![1u8].into()]);
    match way {
        Way::New => {
            let params = MintParams {
                to: OWNER,
                agent_uri: String::new(),
                metadata: vec![],
                intelligent_datas: entries("m"),
                sealed_keys: key,
                agent_seal: OWNER,
                seal_id,
            };
            chain.register_with_seal(params).await
        }
        Way::Clone => {
            let params = CloneFromParams {
                source_agent_id: U256::from(1),
                to: OWNER,
                data_hashes: vec![keccak256(b"a")],
                sealed_keys: key,
                agent_seal: OWNER,
                seal_id,
                caller: OWNER,
                authorizer: OWNER,
                auth_data: vec![].into(),
            };
            ChainClient::clone_from(chain.as_ref(), params).await
        }
    }
}

async fn gas_sent(mint_gas: u128, wallet: Option<u128>, known: bool, way: Way) -> Result<u128, String> {
    let sim = sim(1, |w| {
        w.gas_of_mint = mint_gas;
        w.gas_of_wallets.extend(wallet.map(|gas| (OWNER, gas)));
        w.overrides_known = known;
    });
    let result = mint(&sim.client((4, 10)), way, 7).await;
    let sent = sim.set(|w| w.sent.iter().map(|(_, _, tx, _)| tx.gas).collect::<Vec<_>>());
    match result {
        Ok(_) => Ok(sent[0]),
        Err(e) => {
            assert_eq!(sent, Vec::<u128>::new(), "refused, so nothing goes out");
            Err(e.to_string())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_mint_has_a_most_that_it_may_take() {
    for way in [Way::New, Way::Clone] {
        for (mint, limit) in [
            (1_547_632, 1_857_158),
            (4_271_832, 5_126_198),
            (6_520_000, 7_824_000),
            (7_500_000, 9_000_000),
        ] {
            assert_eq!(gas_sent(mint, None, true, way).await, Ok(limit), "{way:?}");
        }
        for mint in [7_500_001, 30_000_000] {
            let why = gas_sent(mint, None, true, way).await.unwrap_err();
            assert_eq!(
                why,
                format!("the mint takes {mint} gas, more than one mint may: the agent brings too much data")
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_wallet_with_code_of_its_own_gets_a_little_and_no_more() {
    for way in [Way::New, Way::Clone] {
        for own in [0, 3_913, 50_000, 100_000] {
            assert_eq!(
                gas_sent(1_780_365, Some(own), true, way).await,
                Ok(2_236_438),
                "{way:?} {own}"
            );
        }
        for own in [100_001, 456_000, 25_000_000] {
            let why = gas_sent(1_780_365, Some(own), true, way).await.unwrap_err();
            assert!(why.contains("use another wallet"), "{why}");
        }
        let why = gas_sent(7_450_000, Some(0), true, way).await.unwrap_err();
        assert!(why.contains("more than one mint may"), "{why}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_node_without_that_estimate_still_mints_up_to_the_most() {
    for way in [Way::New, Way::Clone] {
        assert_eq!(gas_sent(1_000_000, Some(500_000), false, way).await, Ok(1_800_000));
        assert!(gas_sent(1_000_000, Some(6_500_001), false, way).await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn a_mint_that_goes_through_only_with_the_wallets_code_is_refused() {
    for way in [Way::New, Way::Clone] {
        let sim = sim(1, |w| {
            w.gas_of_wallets.insert(OWNER, 3_913);
            w.mint_wants_the_code = true;
        });
        let why = mint(&sim.client((4, 10)), way, 7).await.unwrap_err().to_string();
        assert!(why.contains("use another wallet"), "{why}");
        assert_eq!(sim.set(|w| w.sent.len()), 0);
    }
}
