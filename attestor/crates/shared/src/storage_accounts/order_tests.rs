use super::rows::{MemoryStorageStore, StorageStore};
use super::settle::max_bytes;
use super::tests::{an_agent_in_order, settings, KEYS};
use super::{AccountStorage, Limits};
use crate::account_service::mocks::MockAccountService;
use crate::account_service::{AccountError, AccountService, Card, CardState, KeyRole};
use crate::agent_storage::mocks::{MockAgentFiles, MockAgentOwners};
use crate::agent_storage::AgentStorage as _;
use crate::kms::MockKmsClient;
use crate::types::SealId;
use alloy::primitives::{Address, B256};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

const AGENT: SealId = SealId::repeat_byte(0x31);
const BASE: i64 = 1_798_190_000;
const ORDERS: u64 = 300;

type Given = Arc<Mutex<BTreeMap<B256, BTreeSet<Address>>>>;

fn no_answer(op: &'static str) -> AccountError {
    AccountError::Unavailable {
        op,
        why: "no answer".into(),
    }
}

fn a_former_owners_key_spends(inner: &MockAccountService, given: &Given, card: &Card) -> bool {
    given.lock().unwrap().iter().any(|(key, owners)| {
        owners.iter().any(|one| format!("{one}") != card.sponsor_id)
            && !inner.key(&key.0).unwrap().revoked
    })
}

fn a_delay(rng: &mut StdRng) -> Duration {
    Duration::from_millis(match rng.gen_range(0..100) {
        0..=69 => rng.gen_range(20..300),
        70..=89 => rng.gen_range(1_000..6_000),
        _ => rng.gen_range(6_000..20_000),
    })
}

struct Net {
    inner: Arc<MockAccountService>,
    rng: Mutex<StdRng>,
    trouble: AtomicBool,
    slow_cards: bool,
    given: Given,
    began: Instant,
    shared: Arc<AtomicBool>,
    /// What the live card pays a month, once its giver has changed it.
    amount: Arc<AtomicI64>,
}

impl Net {
    async fn call<T: Send + 'static>(
        &self,
        op: &'static str,
        run: impl Future<Output = Result<T, AccountError>> + Send + 'static,
    ) -> Result<T, AccountError> {
        let (before, after, fate) = if self.trouble.load(SeqCst) {
            let mut rng = self.rng.lock().unwrap();
            let fate = rng.gen_range(0..100);
            match op {
                "cards" if self.slow_cards && rng.gen_bool(0.5) => (
                    Duration::from_millis(rng.gen_range(1_500..4_800)),
                    Duration::from_millis(20),
                    fate,
                ),
                "take_card" if self.slow_cards && rng.gen_bool(0.4) => {
                    (a_delay(&mut rng), a_delay(&mut rng), fate % 6)
                }
                _ if self.slow_cards => (
                    Duration::from_millis(rng.gen_range(20..200)),
                    Duration::from_millis(rng.gen_range(20..200)),
                    fate,
                ),
                _ => (a_delay(&mut rng), a_delay(&mut rng), fate),
            }
        } else {
            (Duration::from_millis(50), Duration::from_millis(50), 99)
        };
        if fate < 6 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            return Err(no_answer(op));
        }
        let (inner, began) = (self.inner.clone(), self.began);
        let landed = tokio::spawn(async move {
            tokio::time::sleep(before).await;
            inner
                .now
                .store(BASE + began.elapsed().as_secs() as i64, SeqCst);
            let said = run.await;
            tokio::time::sleep(after).await;
            said
        });
        let said = tokio::time::timeout(Duration::from_secs(30), landed).await;
        match said {
            Ok(said) if fate >= 14 => said.unwrap(),
            _ => Err(no_answer(op)),
        }
    }
}

#[async_trait::async_trait]
impl AccountService for Net {
    async fn open(&self, agent: SealId) -> Result<String, AccountError> {
        let inner = self.inner.clone();
        self.call("open", async move { inner.open(agent).await })
            .await
    }
    async fn add_key(
        &self,
        key: &crate::account_service::NewKey,
    ) -> Result<crate::account_service::AddedKey, AccountError> {
        let (inner, key) = (self.inner.clone(), key.clone());
        self.call("add_key", async move { inner.add_key(&key).await })
            .await
    }
    async fn extend_key(&self, key_id: &str, expires_at: i64) -> Result<(), AccountError> {
        let (inner, key_id) = (self.inner.clone(), key_id.to_string());
        self.call("extend_key", async move {
            inner.extend_key(&key_id, expires_at).await
        })
        .await
    }
    async fn cards(&self, account_id: &str) -> Result<Vec<Card>, AccountError> {
        let (inner, account) = (self.inner.clone(), account_id.to_string());
        let amount = self.amount.clone();
        self.call("cards", async move {
            let mut cards = inner.cards(&account).await?;
            let amount = amount.load(SeqCst);
            for card in &mut cards {
                if amount > 0 && card.state == CardState::Active {
                    card.cap_micros = amount;
                }
            }
            Ok(cards)
        })
        .await
    }
    async fn take_card(&self, account_id: &str, card_id: &str) -> Result<Card, AccountError> {
        let (inner, account, card) = (
            self.inner.clone(),
            account_id.to_string(),
            card_id.to_string(),
        );
        let (given, shared) = (self.given.clone(), self.shared.clone());
        self.call("take_card", async move {
            let taken = inner.take_card(&account, &card).await?;
            if a_former_owners_key_spends(&inner, &given, &taken) {
                shared.store(true, SeqCst);
            }
            Ok(taken)
        })
        .await
    }
    async fn leave_card(&self, account_id: &str, card_id: &str) -> Result<(), AccountError> {
        let (inner, account, card) = (
            self.inner.clone(),
            account_id.to_string(),
            card_id.to_string(),
        );
        self.call("leave_card", async move {
            inner.leave_card(&account, &card).await
        })
        .await
    }
    async fn money(
        &self,
        account_id: &str,
        from: i64,
        to: i64,
    ) -> Result<crate::account_service::StorageMoney, AccountError> {
        let (inner, account) = (self.inner.clone(), account_id.to_string());
        self.call(
            "money",
            async move { inner.money(&account, from, to).await },
        )
        .await
    }
    async fn standing(
        &self,
        private_key: &[u8; 32],
    ) -> Result<crate::account_service::Standing, AccountError> {
        let (inner, key) = (self.inner.clone(), *private_key);
        self.call("standing", async move { inner.standing(&key).await })
            .await
    }

    async fn delete_file(
        &self,
        private_key: &[u8; 32],
        hash: alloy::primitives::B256,
    ) -> Result<crate::account_service::Deletion, AccountError> {
        let (inner, key) = (self.inner.clone(), *private_key);
        self.call("delete_file", async move {
            inner.delete_file(&key, hash).await
        })
        .await
    }
    async fn notices_ready(&self) -> Result<bool, AccountError> {
        Ok(true)
    }
    async fn send_notices_code(&self, _address: &str) -> Result<(), AccountError> {
        Ok(())
    }
    async fn bind_notices(&self, _address: &str, _code: &str) -> Result<(), AccountError> {
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Accept {
    offer: String,
    ended: Option<Duration>,
    yes: bool,
}

struct Order {
    on_v2: bool,
    net: Arc<Net>,
    store: Arc<MemoryStorageStore>,
    processes: Vec<Arc<AccountStorage>>,
    owner: Mutex<Address>,
    given: Given,
    accepts: Mutex<Vec<Accept>>,
    handed_back: Mutex<BTreeSet<String>>,
    account: String,
    broken: Mutex<BTreeSet<&'static str>>,
}

impl Order {
    fn broke(&self, what: &'static str) {
        self.broken.lock().unwrap().insert(what);
    }

    fn present(&self) -> Address {
        *self.owner.lock().unwrap()
    }

    fn set_clock(&self) {
        let now = BASE + self.net.began.elapsed().as_secs() as i64;
        self.net.inner.now.store(now, SeqCst);
    }

    async fn an_offer(&self, owner: Address, anew: bool) -> String {
        self.set_clock();
        let sponsor = format!("{owner}");
        if !anew {
            let cards = self.net.inner.cards(&self.account).await.unwrap();
            let open = cards
                .iter()
                .find(|c| c.state == CardState::Offered && c.sponsor_id == sponsor);
            if let Some(open) = open {
                return open.id.clone();
            }
        }
        self.net.inner.offer(&self.account, &sponsor, 1_000_000)
    }

    async fn accept(&self, process: usize, owner: Address, offer: String, wallet: bool) {
        let at = {
            let mut accepts = self.accepts.lock().unwrap();
            accepts.push(Accept {
                offer: offer.clone(),
                ended: None,
                yes: false,
            });
            accepts.len() - 1
        };
        let said = self.processes[process]
            .accept(AGENT, owner, &offer, wallet)
            .await;
        {
            let mut accepts = self.accepts.lock().unwrap();
            accepts[at].ended = Some(self.net.began.elapsed());
            accepts[at].yes = said.is_ok();
        }
        if said.is_ok() {
            self.nobody_elses_key_lives(
                owner,
                "a former owner's key lives after an accept said yes",
            );
        }
    }

    fn nobody_elses_key_lives(&self, owner: Address, what: &'static str) {
        let given = self.given.lock().unwrap().clone();
        for (key, owners) in given {
            if owners.iter().any(|one| *one != owner)
                && !self.net.inner.key(&key.0).unwrap().revoked
            {
                self.broke(what);
            }
        }
    }

    async fn start(&self, process: usize) {
        let owner = self.present();
        let before = self.store.get(AGENT).await.unwrap().filter(|_| self.on_v2);
        let said = self.processes[process].ready(AGENT, owner).await;
        if let (Some(before), Ok(())) = (before, said) {
            if let Some(after) = self.store.get(AGENT).await.unwrap() {
                let foreign_card = before.card_owner.is_some_and(|by| by != owner);
                if foreign_card
                    && before.wanted_card.is_some()
                    && after.wanted_card == before.wanted_card
                {
                    self.broke("a start said yes while a wish was still open");
                }
            }
        }
        let owner = self.present();
        if let Ok(Some(access)) = self.processes[process].for_boot(AGENT, owner).await {
            let key = access.write.unwrap().key;
            let mut given = self.given.lock().unwrap();
            let owners = given.entry(key).or_default();
            owners.insert(owner);
            let many = owners.len() > 1;
            drop(given);
            if many {
                self.broke("one key was given to two owners");
            }
        }
    }

    async fn pass(&self, process: usize) {
        let _ = self.processes[process].tend().await;
    }
}

#[derive(Clone, Copy, Debug)]
struct Kind {
    comes_back: bool,
    pass_beside_accept: bool,
    on_v2: bool,
    slow_cards: bool,
}

async fn one_order(seed: u64, kind: Kind) -> BTreeSet<&'static str> {
    let mut rng = StdRng::seed_from_u64(seed);
    let service = MockAccountService::new();
    service.now.store(BASE, SeqCst);
    let began = Instant::now();
    let store = MemoryStorageStore::with_now(move || BASE + began.elapsed().as_secs() as i64);
    let files = MockAgentFiles::new();
    let people: Vec<Address> = (0..3).map(|n| Address::repeat_byte(0xa0 + n)).collect();
    let account = an_agent_in_order(
        store.clone(),
        service.clone(),
        files.clone(),
        AGENT,
        people[0],
    )
    .await;
    if !kind.on_v2 {
        files.files.lock().unwrap().clear();
    }
    let owners = MockAgentOwners::all(people[0]);
    let given: Given = Default::default();
    let net = Arc::new(Net {
        inner: service.clone(),
        rng: Mutex::new(StdRng::seed_from_u64(seed ^ 0x5eed)),
        trouble: AtomicBool::new(true),
        slow_cards: kind.slow_cards,
        given: given.clone(),
        began,
        shared: Default::default(),
        amount: Default::default(),
    });
    let processes = (0..2)
        .map(|_| {
            AccountStorage::over(
                Some(settings()),
                16602,
                KEYS.contract,
                store.clone(),
                Some(net.clone()),
                Arc::new(MockKmsClient::dev()),
                files.clone(),
                owners.clone(),
            )
            .with_limits(Limits::default())
            .with_moments(move || BASE * 1000 + began.elapsed().as_millis() as i64)
        })
        .collect();
    let order = Arc::new(Order {
        on_v2: kind.on_v2,
        net: net.clone(),
        store: store.clone(),
        processes,
        owner: Mutex::new(people[0]),
        given: given.clone(),
        accepts: Default::default(),
        handed_back: Default::default(),
        account: account.clone(),
        broken: Default::default(),
    });
    order.start(0).await;

    let mut tasks: Vec<(bool, tokio::task::JoinHandle<()>)> = Vec::new();
    let mut next_person = 0xb0u8;
    for _ in 0..rng.gen_range(4..14) {
        let process = rng.gen_range(0..2);
        let dies = rng
            .gen_bool(0.2)
            .then(|| Duration::from_millis(rng.gen_range(0..25_000)));
        let what = rng.gen_range(0..100);
        let one = order.clone();
        match what {
            0..=34 => {
                let (anew, wallet) = (rng.gen_bool(0.5), rng.gen_bool(0.8));
                if !kind.pass_beside_accept {
                    for (is_pass, task) in &tasks {
                        if *is_pass {
                            finished(task).await;
                        }
                    }
                }
                let owner = order.present();
                let offer = order.an_offer(owner, anew).await;
                let run = async move { one.accept(process, owner, offer, wallet).await };
                tasks.push((false, tokio::spawn(until_it_dies(dies, run))));
            }
            35..=54 => {
                let run = async move { one.start(process).await };
                tasks.push((
                    !kind.pass_beside_accept,
                    tokio::spawn(until_it_dies(dies, run)),
                ));
            }
            55..=74 => {
                if !kind.pass_beside_accept {
                    for (is_pass, task) in &tasks {
                        if !*is_pass {
                            finished(task).await;
                        }
                    }
                }
                let run = async move { one.pass(process).await };
                tasks.push((true, tokio::spawn(until_it_dies(dies, run))));
            }
            75..=89 => {
                let was = order.present();
                let to = if kind.comes_back {
                    let others: Vec<_> = people.iter().filter(|p| **p != was).collect();
                    *others[rng.gen_range(0..others.len())]
                } else {
                    next_person += 1;
                    Address::repeat_byte(next_person)
                };
                *order.owner.lock().unwrap() = to;
                owners.sold(AGENT, to);
            }
            _ => {
                order.set_clock();
                let cards = service.cards(&account).await.unwrap();
                if let Some(live) = cards.iter().find(|c| c.state == CardState::Active) {
                    service.hand_back(&live.id);
                    order.handed_back.lock().unwrap().insert(live.id.clone());
                }
            }
        }
        let pause = match rng.gen_range(0..100) {
            0..=29 => 0,
            30..=69 => rng.gen_range(0..3_000),
            70..=94 => rng.gen_range(3_000..60_000),
            _ => 3_600_000,
        };
        tokio::time::sleep(Duration::from_millis(pause)).await;
    }
    for (_, task) in &tasks {
        finished(task).await;
    }
    tokio::time::sleep(Duration::from_secs(200)).await;

    net.trouble.store(false, SeqCst);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(86_400)).await;
        order.pass(0).await;
    }
    let row = store.get(AGENT).await.unwrap().unwrap();
    if row.wanted_card.is_some() {
        order.broke("a wish stays after three quiet days");
    }

    let accepts = order.accepts.lock().unwrap().clone();
    if let Some(last) = accepts.last() {
        let alone = accepts[..accepts.len() - 1]
            .iter()
            .all(|a| a.ended.is_some());
        let cards = service.cards(&account).await.unwrap();
        let state = cards.iter().find(|c| c.id == last.offer).unwrap().state;
        let ended = order.handed_back.lock().unwrap().contains(&last.offer);
        if last.yes && alone && !ended && state != CardState::Active {
            order.broke(
                "the card of the last accept, which said yes, is gone and nobody asked for that",
            );
        }
        let live = cards.iter().any(|c| c.state == CardState::Active);
        if last.yes && alone && !ended && !live {
            order.broke("no card is left at all");
        }
    }

    let a_moment = || tokio::time::sleep(Duration::from_secs(2));
    a_moment().await;
    let owner = order.present();
    let offer = order.an_offer(owner, true).await;
    order.accept(0, owner, offer, true).await;
    a_moment().await;
    let yes = order.accepts.lock().unwrap().last().unwrap().yes;
    if !yes {
        order.broke("the present owner's accept does not work");
    }
    if order.processes[1].ready(AGENT, owner).await.is_err() {
        order.broke("the present owner has a card in force and cannot start");
    }
    a_moment().await;
    match order.processes[1].for_boot(AGENT, owner).await {
        Ok(Some(access)) => {
            let key = access.write.unwrap().key;
            let known = service.key(&key.0).unwrap();
            if known.revoked {
                order.broke("a boot of the present owner gets a revoked key");
            }
            let given = order.given.lock().unwrap();
            if given
                .get(&key)
                .is_some_and(|o| o.iter().any(|one| *one != owner))
            {
                drop(given);
                order.broke("a boot of the present owner gets a former owner's key");
            }
        }
        _ => {
            order.broke("a boot of the present owner gets no key");
        }
    }
    order.nobody_elses_key_lives(owner, "a former owner's key lives at the end");
    if net.shared.load(SeqCst) {
        order.broke("a card was taken while a former owner's key still worked");
    }
    let live = service
        .keys()
        .iter()
        .filter(|k| k.role == KeyRole::Own && !k.revoked)
        .count();
    if live > 1 {
        order.broke("two own keys live at the end");
    }
    let broken = order.broken.lock().unwrap().clone();
    broken
}

async fn finished(task: &tokio::task::JoinHandle<()>) {
    while !task.is_finished() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn until_it_dies(dies: Option<Duration>, run: impl Future<Output = ()> + Send) {
    match dies {
        None => run.await,
        Some(after) => {
            let _ = tokio::time::timeout(after, run).await;
        }
    }
}

async fn many(kind: Kind) -> BTreeMap<&'static str, u64> {
    let mut found: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in 0..ORDERS {
        let broken = one_order(seed, kind).await;
        for what in &broken {
            *found.entry(what).or_default() += 1;
        }
    }
    found
}

#[tokio::test(start_paused = true)]
async fn orders_whose_passes_and_accepts_take_turns_break_nothing() {
    for on_v2 in [true, false] {
        let found = many(Kind {
            comes_back: false,
            pass_beside_accept: false,
            on_v2,
            slow_cards: false,
        })
        .await;
        assert!(found.is_empty(), "{found:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn orders_with_the_pass_beside_an_accept_break_nothing() {
    let found = many(Kind {
        comes_back: false,
        pass_beside_accept: true,
        on_v2: true,
        slow_cards: false,
    })
    .await;
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test(start_paused = true)]
async fn orders_in_which_an_agent_comes_back_break_nothing() {
    let found = many(Kind {
        comes_back: true,
        pass_beside_accept: true,
        on_v2: true,
        slow_cards: false,
    })
    .await;
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test(start_paused = true)]
async fn orders_with_a_slow_list_of_cards_break_nothing() {
    let found = many(Kind {
        comes_back: false,
        pass_beside_accept: true,
        on_v2: true,
        slow_cards: true,
    })
    .await;
    assert!(found.is_empty(), "{found:?}");
}

/// The giver changes the amount while the owner's page, starts and the pass
/// read the cards, some of them slowly and some without an answer. Gives back
/// the amount that ought to be in force and the one that is, when a reading
/// that began after the last change came in and the two are not the same.
async fn an_order_of_amounts(seed: u64) -> Option<(u64, u64)> {
    let mut rng = StdRng::seed_from_u64(seed);
    let service = MockAccountService::new();
    service.now.store(BASE, SeqCst);
    let began = Instant::now();
    let store = MemoryStorageStore::with_now(move || BASE + began.elapsed().as_secs() as i64);
    let files = MockAgentFiles::new();
    let owner = Address::repeat_byte(0xa0);
    an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, owner).await;
    let net = Arc::new(Net {
        inner: service,
        rng: Mutex::new(StdRng::seed_from_u64(seed ^ 0x5eed)),
        trouble: AtomicBool::new(true),
        slow_cards: rng.gen_bool(0.3),
        given: Default::default(),
        began,
        shared: Default::default(),
        amount: Default::default(),
    });
    let processes: Vec<Arc<AccountStorage>> = (0..2)
        .map(|_| {
            AccountStorage::over(
                Some(settings()),
                16602,
                KEYS.contract,
                store.clone(),
                Some(net.clone()),
                Arc::new(MockKmsClient::dev()),
                files.clone(),
                MockAgentOwners::all(owner),
            )
            .with_moments(move || BASE * 1000 + began.elapsed().as_millis() as i64)
        })
        .collect();

    let mut looks = Vec::new();
    let mut others = Vec::new();
    for _ in 0..rng.gen_range(4..16) {
        let storage = processes[rng.gen_range(0..2)].clone();
        match rng.gen_range(0..10) {
            0..=2 => {
                net.amount.store(rng.gen_range(1..200) * 10_000, SeqCst);
                looks.clear();
            }
            3..=7 => looks.push(tokio::spawn(async move {
                let view = storage.look(AGENT, owner).await.unwrap();
                view.offers.is_some()
            })),
            8 => others.push(tokio::spawn(async move {
                let _ = storage.ready(AGENT, owner).await;
            })),
            _ => others.push(tokio::spawn(async move {
                let _ = storage.tend().await;
            })),
        }
        tokio::time::sleep(Duration::from_millis(rng.gen_range(0..400))).await;
    }
    let mut came_in = false;
    for look in looks {
        came_in |= look.await.unwrap();
    }
    for other in others {
        other.await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    let amount = net.amount.load(SeqCst);
    let own = processes[0].own_account(AGENT).await.unwrap().unwrap();
    let ought = max_bytes(amount);
    (came_in && amount > 0 && own.max_bytes != ought).then_some((ought, own.max_bytes))
}

#[tokio::test(start_paused = true)]
async fn whoever_has_looked_after_the_last_change_has_the_amount_in_force() {
    let mut wrong = Vec::new();
    for seed in 0..ORDERS * 3 {
        if let Some((ought, is)) = an_order_of_amounts(seed).await {
            wrong.push((seed, ought, is));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} orders: {:?}",
        wrong.len(),
        ORDERS * 3,
        &wrong[..wrong.len().min(5)]
    );
}
