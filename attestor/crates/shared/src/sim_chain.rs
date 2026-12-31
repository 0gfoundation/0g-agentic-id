use crate::chain::{connect_over, AgenticID, ICloneGate, IMulticall3, MULTICALL3};
use crate::nonce_submit::NonceLock;
use crate::traits::ChainClient;
use crate::wallet::InMemoryBook;
use alloy::consensus::{Transaction as _, TxEnvelope};
use alloy::eips::eip2718::Decodable2718;
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::rpc::json_rpc::{RequestPacket, ResponsePacket};
use alloy::sol_types::{SolCall, SolValue};
use alloy::transports::{TransportError, TransportErrorKind, TransportFut};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const GWEI: u128 = 1_000_000_000;
pub const OG: u128 = 1_000_000_000_000_000_000;
pub const CONTRACT: Address = Address::repeat_byte(0xc0);
pub const GATE: Address = Address::repeat_byte(0xc1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTx {
    pub hash: B256,
    pub nonce: u64,
    pub tip: u128,
    pub max: u128,
    pub gas: u128,
    pub to: Address,
    pub input: Bytes,
}

impl PoolTx {
    pub fn what(&self) -> &'static str {
        if self.to != CONTRACT {
            return "empty";
        }
        let selector: [u8; 4] = self.input[..4].try_into().unwrap();
        match selector {
            AgenticID::updateCall::SELECTOR => "update",
            AgenticID::setAgentURICall::SELECTOR => "setAgentURI",
            AgenticID::registerWithSealCall::SELECTOR => "mint",
            _ => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Mined {
    pub nonce: u64,
    pub hash: B256,
    pub what: &'static str,
    pub tip: u128,
    pub cost: u128,
    pub block: u64,
    pub at: Duration,
}

#[derive(Clone, Default)]
pub struct State {
    pub nonce: u64,
    pub entries: HashMap<U256, Vec<(String, B256)>>,
    pub owners: HashMap<U256, Address>,
    pub uris: HashMap<U256, String>,
    pub minted: HashMap<B256, U256>,
}

pub struct World {
    pub blocks: Vec<Arc<State>>,
    pub pools: Vec<BTreeMap<u64, PoolTx>>,
    pub cut_off: Vec<bool>,
    pub behind: Vec<usize>,
    pub min_tip: u128,
    pub suggested: u128,
    pub producing: bool,
    pub balance: u128,
    pub receipts: HashMap<B256, (u64, bool)>,
    pub mined: Vec<Mined>,
    pub known: HashMap<B256, PoolTx>,
    pub gas_of_update: u128,
    pub gas_of_mint: u128,
    pub gas_of_wallets: HashMap<Address, u128>,
    pub overrides_known: bool,
    pub mint_wants_the_code: bool,
    pub paused: bool,
    pub turn: usize,
    pub calls: HashMap<String, u64>,
    pub sent: Vec<(Duration, usize, PoolTx, Result<(), String>)>,
    pub pick: Option<Arc<dyn Fn(&str, usize) -> usize + Send + Sync>>,
    pub history: Vec<(U256, B256, Duration)>,
    pub down: bool,
    pub answers_lost: usize,
    pub writes_hang: bool,
    pub version: String,
    pub gossip: Duration,
    pub refuses: Option<Arc<dyn Fn(&PoolTx) -> Option<String> + Send + Sync>>,
    pub reverts: usize,
    pub slots: Option<usize>,
    pub most_in_a_block: Option<usize>,
    pub answers_only: Vec<bool>,
    on_the_way: Vec<(Duration, usize, PoolTx)>,
    start: tokio::time::Instant,
}

impl World {
    pub fn state(&self) -> &State {
        self.blocks.last().unwrap()
    }

    pub fn change(&mut self, f: impl FnOnce(&mut State)) {
        let mut state = self.state().clone();
        f(&mut state);
        *self.blocks.last_mut().unwrap() = Arc::new(state);
    }

    pub fn since(&self) -> Duration {
        self.start.elapsed()
    }

    fn head(&self, node: usize) -> usize {
        (self.blocks.len() - 1).saturating_sub(self.behind[node])
    }

    fn mine(&mut self) {
        self.arrive();
        if !self.producing {
            return;
        }
        let number = self.blocks.len() as u64;
        let at = self.since();
        let mut state: Option<State> = None;
        for _ in 0..self.most_in_a_block.unwrap_or(usize::MAX) {
            let nonce = state.as_ref().map_or(self.state().nonce, |s| s.nonce);
            let best = self
                .pools
                .iter()
                .zip(self.cut_off.iter().zip(&self.answers_only))
                .filter(|(_, (cut, answers))| !**cut && !**answers)
                .filter_map(|(pool, _)| pool.get(&nonce))
                .max_by_key(|tx| tx.tip)
                .cloned();
            let Some(tx) = best else { break };
            let price = tx.tip.min(tx.max);
            if price < self.min_tip || price * tx.gas > self.balance {
                break;
            }
            let used = match tx.what() {
                "empty" => 21_000,
                "update" => self.gas_of_update,
                _ => 300_000,
            };
            let cost = used * price;
            self.balance -= cost;
            let s = state.get_or_insert_with(|| (**self.blocks.last().unwrap()).clone());
            s.nonce = nonce + 1;
            let reverts = tx.what() == "update" && self.reverts > 0;
            self.reverts -= usize::from(reverts);
            match tx.what() {
                _ if reverts => {}
                "update" => {
                    let call = AgenticID::updateCall::abi_decode(&tx.input, true).unwrap();
                    let entries: Vec<_> = call
                        .newDatas
                        .into_iter()
                        .map(|d| (d.dataDescription, d.dataHash))
                        .collect();
                    let version = crate::commits::version_of(
                        &entries
                            .iter()
                            .map(|(d, h)| crate::IntelligentData {
                                description: d.clone(),
                                data_hash: *h,
                            })
                            .collect::<Vec<_>>(),
                    );
                    self.history.push((call.tokenId, version, at));
                    s.entries.insert(call.tokenId, entries);
                }
                "setAgentURI" => {
                    let call = AgenticID::setAgentURICall::abi_decode(&tx.input, true).unwrap();
                    s.uris.insert(call.agentId, call.newURI);
                }
                "mint" => {
                    let call =
                        AgenticID::registerWithSealCall::abi_decode(&tx.input, true).unwrap();
                    let id = U256::from(1000 + s.minted.len());
                    s.minted.insert(call.sealId, id);
                }
                _ => {}
            }
            self.receipts.insert(tx.hash, (number, !reverts));
            self.mined.push(Mined {
                nonce,
                hash: tx.hash,
                what: tx.what(),
                tip: tx.tip,
                cost,
                block: number,
                at,
            });
        }
        let next = state.map_or_else(|| self.blocks.last().unwrap().clone(), Arc::new);
        let nonce = next.nonce;
        self.blocks.push(next);
        for pool in &mut self.pools {
            pool.retain(|n, _| *n >= nonce);
        }
    }

    fn put_from_a_node(&mut self, node: usize, tx: &PoolTx) {
        let next = self.blocks[self.head(node)].nonce;
        let pool = &self.pools[node];
        let is_new = !pool.contains_key(&tx.nonce) && tx.nonce > next;
        if !(is_new && self.slots.is_some_and(|most| pool.len() >= most)) {
            let _ = self.put(node, tx);
        }
    }

    fn put(&mut self, node: usize, tx: &PoolTx) -> Result<(), String> {
        if let Some(no) = self.refuses.as_ref().and_then(|refuses| refuses(tx)) {
            return Err(no);
        }
        if tx.tip > tx.max {
            return Err("max priority fee per gas higher than max fee per gas".into());
        }
        let nonce = self.blocks[self.head(node)].nonce;
        if tx.nonce < nonce {
            return Err(format!(
                "nonce too low: next nonce {nonce}, tx nonce {}",
                tx.nonce
            ));
        }
        if tx.max * tx.gas > self.balance {
            return Err("insufficient funds for gas * price + value".into());
        }
        if let Some(there) = self.pools[node].get(&tx.nonce) {
            if there.hash == tx.hash {
                return Err("already known".into());
            }
            if tx.tip * 10 < there.tip * 11 || tx.max * 10 < there.max * 11 {
                return Err("replacement transaction underpriced".into());
            }
        }
        self.pools[node].insert(tx.nonce, tx.clone());
        Ok(())
    }

    fn take(&mut self, node: usize, tx: PoolTx) -> Result<(), String> {
        let taken = self.put(node, &tx);
        self.known.insert(tx.hash, tx.clone());
        if taken.is_ok() && !self.cut_off[node] && !self.gossip.is_zero() {
            for other in 0..self.pools.len() {
                if other != node && !self.cut_off[other] {
                    self.on_the_way
                        .push((self.since() + self.gossip, other, tx.clone()));
                }
            }
        } else if taken.is_ok() && !self.cut_off[node] {
            for other in 0..self.pools.len() {
                if other != node && !self.cut_off[other] {
                    self.put_from_a_node(other, &tx);
                }
            }
        }
        self.sent.push((self.since(), node, tx, taken.clone()));
        taken
    }

    pub fn connect(&mut self, node: usize) {
        self.cut_off[node] = false;
        let theirs: Vec<PoolTx> = self.pools[node].values().cloned().collect();
        for tx in theirs {
            for other in 0..self.pools.len() {
                if other != node && !self.cut_off[other] {
                    self.put_from_a_node(other, &tx);
                }
            }
        }
    }

    fn pending_nonce(&self, node: usize) -> u64 {
        let mut nonce = self.blocks[self.head(node)].nonce;
        while self.pools[node].contains_key(&nonce) {
            nonce += 1;
        }
        nonce
    }

    fn state_at(&self, node: usize, at: &Value) -> Result<&Arc<State>, String> {
        let head = self.head(node);
        let block = match at.as_str() {
            Some(n) if n.starts_with("0x") => {
                usize::from_str_radix(n.trim_start_matches("0x"), 16).unwrap()
            }
            _ => head,
        };
        if block > head {
            return Err("header not found".into());
        }
        Ok(&self.blocks[block])
    }

    fn call(&self, node: usize, to: Address, data: &[u8], at: &Value) -> Result<Vec<u8>, String> {
        if to == MULTICALL3 {
            let asked = IMulticall3::tryBlockAndAggregateCall::abi_decode(data, true).unwrap();
            let answers: Vec<_> = asked
                .calls
                .iter()
                .map(|question| {
                    let said = self.call(node, question.target, &question.callData, at);
                    IMulticall3::Answer {
                        success: said.is_ok(),
                        returnData: said.unwrap_or_default().into(),
                    }
                })
                .collect();
            return Ok((U256::from(self.head(node)), B256::ZERO, answers).abi_encode_params());
        }
        let state = self.state_at(node, at)?;
        assert_eq!(to, CONTRACT);
        let selector: [u8; 4] = data[..4].try_into().unwrap();
        Ok(match selector {
            AgenticID::intelligentDatasOfCall::SELECTOR => {
                let id = U256::from_be_slice(&data[4..36]);
                let datas: Vec<AgenticID::IntelligentData> = state
                    .entries
                    .get(&id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(d, h)| AgenticID::IntelligentData {
                        dataDescription: d,
                        dataHash: h,
                    })
                    .collect();
                (datas,).abi_encode_params()
            }
            AgenticID::ownerOfCall::SELECTOR => {
                let id = U256::from_be_slice(&data[4..36]);
                state
                    .owners
                    .get(&id)
                    .copied()
                    .unwrap_or(Address::repeat_byte(0x0e))
                    .abi_encode()
            }
            AgenticID::VERSIONCall::SELECTOR => (self.version.clone(),).abi_encode_params(),
            AgenticID::isTrustedAttestorCall::SELECTOR => true.abi_encode(),
            AgenticID::getAgentIdBySealIdCall::SELECTOR => {
                let seal = B256::from_slice(&data[4..36]);
                state
                    .minted
                    .get(&seal)
                    .copied()
                    .unwrap_or(U256::ZERO)
                    .abi_encode()
            }
            other => panic!("sim_chain: call {other:02x?}"),
        })
    }

    fn arrive(&mut self) {
        let now = self.since();
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.on_the_way)
            .into_iter()
            .partition(|(at, ..)| *at <= now);
        self.on_the_way = later;
        for (_, node, tx) in due {
            self.put_from_a_node(node, &tx);
        }
    }

    fn answer(&mut self, node: usize, method: &str, params: &Value) -> Result<Value, String> {
        self.arrive();
        let hex = |n: u128| json!(format!("0x{n:x}"));
        Ok(match method {
            "eth_chainId" => hex(16661),
            "eth_blockNumber" => hex(self.head(node) as u128),
            "eth_maxPriorityFeePerGas" => hex(self.suggested),
            "eth_gasPrice" => hex(self.suggested),
            "eth_getBalance" => hex(self.balance),
            "eth_getTransactionCount" => {
                if params[1] == json!("pending") {
                    hex(self.pending_nonce(node) as u128)
                } else {
                    hex(self.state_at(node, &params[1])?.nonce as u128)
                }
            }
            "eth_getBlockByNumber" => {
                let n = params[0]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x")
                    .to_string();
                let mut block =
                    alloy::rpc::types::Block::<alloy::rpc::types::Transaction>::default();
                block.header.number = u64::from_str_radix(&n, 16).unwrap_or(self.head(node) as u64);
                serde_json::to_value(block).unwrap()
            }
            "eth_estimateGas" => {
                if self.paused {
                    return Err("execution reverted: EnforcedPause".into());
                }
                let data = params[0].get("input").or(params[0].get("data")).unwrap();
                let data: Bytes = data.as_str().unwrap().parse().unwrap();
                let is_update = data[..4] == AgenticID::updateCall::SELECTOR;
                if is_update && !crate::chain::agentic_id_lets_attestors_update(&self.version) {
                    return Err("execution reverted: ERC721InsufficientApproval".into());
                }
                let to = match data[..4].try_into().unwrap() {
                    AgenticID::registerWithSealCall::SELECTOR => {
                        AgenticID::registerWithSealCall::abi_decode(&data, true).unwrap().to
                    }
                    ICloneGate::cloneFromCall::SELECTOR => {
                        ICloneGate::cloneFromCall::abi_decode(&data, true).unwrap().to
                    }
                    _ => return Ok(hex(self.gas_of_update)),
                };
                let without = params.get(2).is_some_and(|o| o[to.to_string().to_lowercase()]["code"] == "0x");
                if without && !self.overrides_known {
                    return Err("too many arguments, want at most 2".into());
                }
                if without && self.mint_wants_the_code {
                    return Err("execution reverted: CloneNotAuthorized".into());
                }
                let own = self.gas_of_wallets.get(&to).filter(|_| !without);
                hex(self.gas_of_mint + own.copied().unwrap_or(0))
            }
            "eth_getCode" => {
                let of: Address = params[0].as_str().unwrap().parse().unwrap();
                json!(if self.gas_of_wallets.contains_key(&of) { "0xef0100" } else { "0x" })
            }
            "eth_call" => {
                let call = &params[0];
                let to: Address = call["to"].as_str().unwrap().parse().unwrap();
                let data = call.get("input").or(call.get("data")).unwrap();
                let data: Bytes = data.as_str().unwrap().parse().unwrap();
                json!(Bytes::from(self.call(node, to, &data, &params[1])?))
            }
            "eth_sendRawTransaction" => {
                let raw: Bytes = params[0].as_str().unwrap().parse().unwrap();
                let tx = TxEnvelope::decode_2718(&mut raw.as_ref()).unwrap();
                let hash = *tx.tx_hash();
                let TxEnvelope::Eip1559(signed) = &tx else {
                    panic!("sim_chain: not a transaction of type 2")
                };
                let inner = signed.tx();
                let tx = PoolTx {
                    hash,
                    nonce: inner.nonce(),
                    tip: inner.max_priority_fee_per_gas,
                    max: inner.max_fee_per_gas,
                    gas: inner.gas_limit(),
                    to: inner.to.to().copied().unwrap(),
                    input: inner.input.clone(),
                };
                self.take(node, tx)?;
                json!(hash)
            }
            "eth_getTransactionReceipt" => {
                let hash: B256 = params[0].as_str().unwrap().parse().unwrap();
                match self.receipts.get(&hash) {
                    Some((block, ok)) if *block as usize <= self.head(node) => json!({
                        "transactionHash": hash,
                        "transactionIndex": "0x0",
                        "blockHash": B256::repeat_byte(1),
                        "blockNumber": format!("0x{block:x}"),
                        "from": Address::ZERO,
                        "to": CONTRACT,
                        "cumulativeGasUsed": "0x1",
                        "gasUsed": "0x1",
                        "contractAddress": null,
                        "logs": [],
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "status": if *ok { "0x1" } else { "0x0" },
                        "effectiveGasPrice": "0x1",
                        "type": "0x2",
                    }),
                    _ => Value::Null,
                }
            }
            "eth_getTransactionByHash" => {
                let hash: B256 = params[0].as_str().unwrap().parse().unwrap();
                let there = self.pools[node].values().any(|tx| tx.hash == hash)
                    || self
                        .receipts
                        .get(&hash)
                        .is_some_and(|(b, _)| *b as usize <= self.head(node));
                match self.known.get(&hash) {
                    Some(tx) if there => json!({
                        "hash": hash,
                        "nonce": format!("0x{:x}", tx.nonce),
                        "blockHash": null, "blockNumber": null, "transactionIndex": null,
                        "from": Address::ZERO, "to": tx.to, "value": "0x0",
                        "gas": format!("0x{:x}", tx.gas),
                        "maxFeePerGas": format!("0x{:x}", tx.max),
                        "maxPriorityFeePerGas": format!("0x{:x}", tx.tip),
                        "input": "0x", "chainId": "0x4115", "accessList": [], "type": "0x2",
                        "r": "0x1", "s": "0x1", "v": "0x0", "yParity": "0x0",
                    }),
                    _ => Value::Null,
                }
            }
            other => panic!("sim_chain: {other}"),
        })
    }

    pub fn mined(&self, what: &str) -> usize {
        self.mined.iter().filter(|m| m.what == what).count()
    }

    pub fn dearest(&self) -> u128 {
        self.mined.iter().map(|m| m.tip).max().unwrap_or(0) / GWEI
    }

    pub fn forget_pools(&mut self) {
        self.pools.iter_mut().for_each(BTreeMap::clear);
    }
}

const WALLET: [u8; 32] = [0x77; 32];

#[derive(Clone)]
pub struct Sim {
    world: Arc<Mutex<World>>,
    lock: NonceLock,
    pub book: Arc<InMemoryBook>,
}

impl Sim {
    pub fn new(nodes: usize, block_every: Duration) -> Self {
        let world = World {
            blocks: vec![Arc::new(State::default())],
            pools: vec![BTreeMap::new(); nodes],
            cut_off: vec![false; nodes],
            behind: vec![0; nodes],
            min_tip: 0,
            suggested: GWEI,
            producing: true,
            balance: 1000 * OG,
            receipts: HashMap::new(),
            mined: vec![],
            known: HashMap::new(),
            gas_of_update: 545_000,
            gas_of_mint: 545_000,
            gas_of_wallets: HashMap::new(),
            overrides_known: true,
            mint_wants_the_code: false,
            paused: false,
            turn: 0,
            calls: HashMap::new(),
            sent: vec![],
            pick: None,
            history: vec![],
            down: false,
            answers_lost: 0,
            writes_hang: false,
            version: "1.5.0".into(),
            gossip: Duration::ZERO,
            refuses: None,
            reverts: 0,
            slots: None,
            most_in_a_block: None,
            answers_only: vec![false; nodes],
            on_the_way: vec![],
            start: tokio::time::Instant::now(),
        };
        let sim = Self {
            world: Arc::new(Mutex::new(world)),
            lock: NonceLock::in_memory(),
            book: InMemoryBook::new(),
        };
        let chain = sim.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(block_every).await;
                chain.set(|w| w.mine());
            }
        });
        sim
    }

    pub fn set<R>(&self, f: impl FnOnce(&mut World) -> R) -> R {
        f(&mut self.world.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn client(&self, prices: (u64, u64)) -> Arc<dyn ChainClient> {
        let (lock, book) = (self.lock.clone(), self.book.clone());
        connect_over(self.clone(), CONTRACT, WALLET, prices, Some(GATE), lock, book).unwrap()
    }
}

impl tower::Service<RequestPacket> for Sim {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), TransportError>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: RequestPacket) -> Self::Future {
        let sim = self.clone();
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let RequestPacket::Single(request) = request else {
                panic!("sim_chain: a batch")
            };
            let method = request.method().to_string();
            let params: Value = request
                .params()
                .map_or(Value::Null, |p| serde_json::from_str(p.get()).unwrap());
            let id = serde_json::to_value(request.id()).unwrap();
            if method == "eth_sendRawTransaction" && sim.set(|w| w.writes_hang) {
                tokio::time::sleep(crate::nonce_submit::RPC_TIMEOUT).await;
                return Err(TransportErrorKind::custom_str("operation timed out"));
            }
            let answer = sim.set(|w| {
                if w.down {
                    return None;
                }
                *w.calls.entry(method.clone()).or_default() += 1;
                if method == "eth_getBlockByNumber" {
                    return Some(w.answer(0, &method, &params));
                }
                let node = match &w.pick {
                    Some(pick) => pick(&method, w.turn),
                    None => w.turn % w.pools.len(),
                };
                w.turn += 1;
                let answer = w.answer(node, &method, &params);
                if method == "eth_sendRawTransaction" && w.answers_lost > 0 {
                    w.answers_lost -= 1;
                    return None;
                }
                Some(answer)
            });
            let Some(answer) = answer else {
                return Err(TransportErrorKind::custom_str("connection refused"));
            };
            let reply = match answer {
                Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                Err(message) => {
                    json!({"jsonrpc": "2.0", "id": id, "error": {"code": if message.contains("reverted") { 3 } else { -32000 }, "message": message}})
                }
            };
            tokio::time::sleep(Duration::from_millis(40)).await;
            Ok(serde_json::from_str(&reply.to_string()).unwrap())
        })
    }
}
