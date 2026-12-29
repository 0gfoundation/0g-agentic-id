use crate::chain::decode_err;
use crate::clock;
use crate::nonce_submit::{NonceLock, SUBMIT_TIMEOUT};
use crate::traits::{Stuck, Tended};
use crate::types::TransactionOutcome;
use alloy::consensus::TxEnvelope;
use alloy::eips::eip2718::{Decodable2718, Encodable2718};
use alloy::network::{EthereumWallet, TransactionBuilder};
use alloy::primitives::{Address, TxHash, TxKind, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::{TransactionReceipt, TransactionRequest};
use alloy::transports::{Transport, TransportError};
use async_trait::async_trait;
use chrono::{DateTime, Duration as Age, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const HANGS_AFTER: Duration = Duration::from_secs(175);
pub const HANGS_AFTER_BLOCKS: u64 = 60;
pub const VOID_AFTER: Duration = Duration::from_secs(15 * 60);
pub const AT_ONCE: usize = 32;
pub const TIMES_THE_USUAL: u128 = 3;
pub const MOST_OPEN: usize = 16;
pub const MOST_OPEN_SAVES: usize = 12;
pub const MOST_OPEN_ENTRIES: usize = 8;
pub const ROOM_WAIT: Duration = Duration::from_secs(5 * 60);
const LOOK_FOR_ROOM: Duration = Duration::from_secs(2);
const BETWEEN_TWO_LOOKS: Duration = Duration::from_secs(2 * 60);
const PRICED_LATELY: Duration = Duration::from_secs(150);
const SURE_AFTER_BLOCKS: u64 = 100;
const TRIES: u32 = 8;
const STAYS_DEAR_SECS: i64 = 60 * 60;
const LOST_AFTER_SECS: i64 = 10 * 60;
const KEPT_DAYS: i64 = 7;
const VOID_GAS: u128 = 21_000;

#[derive(Debug, thiserror::Error)]
#[error("{0} transactions of the attestor's wallet are under way, no more until some of them are mined")]
pub struct NoRoom(pub usize);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub nonce: u64,
    pub what: String,
    pub raw: Vec<u8>,
    pub hashes: Vec<TxHash>,
    pub void: bool,
    pub tip: u128,
    pub most: u128,
    pub priced_at: DateTime<Utc>,
    pub settled_at: Option<DateTime<Utc>>,
    pub settled_block: Option<u64>,
}

type Price = (u128, u128);

impl Sent {
    fn was_raised(&self) -> bool {
        self.hashes.len() > 1 && !self.void
    }

    fn price(&self) -> Price {
        (self.tip, self.most)
    }
}

fn dearest(a: Price, b: Price) -> Price {
    (a.0.max(b.0), a.1.max(b.1))
}

#[async_trait]
pub trait WalletBook: Send + Sync {
    async fn write(&self, sent: &Sent) -> anyhow::Result<()>;
    async fn strike(&self, nonce: u64) -> anyhow::Result<()>;
    async fn known(&self, from: u64) -> anyhow::Result<Vec<Sent>>;
    async fn open(&self) -> anyhow::Result<Vec<Sent>>;
    async fn find(&self, hash: TxHash) -> anyhow::Result<Option<Sent>>;
    async fn settle(&self, below: u64, block: u64, now: DateTime<Utc>) -> anyhow::Result<()>;
    async fn reopen(&self, from: u64, settled_by: u64) -> anyhow::Result<u64>;
    async fn raised_since(&self, since: DateTime<Utc>) -> anyhow::Result<Option<(u128, u128)>>;
    async fn forget(&self, before: DateTime<Utc>) -> anyhow::Result<()>;
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    NonceUsed,
    TooCheap,
    NoMoney,
    Other,
}

enum Said {
    Taken,
    Nothing(TransportError),
    Unknown(TransportError),
    Refused(Refusal, TransportError),
}

fn said<R>(answer: Result<R, TransportError>) -> Said {
    let error = match answer {
        Ok(_) => return Said::Taken,
        Err(error) => error,
    };
    let Some(answer) = error.as_error_resp() else {
        return Said::Nothing(error);
    };
    let text = answer.message.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
    if has(&["already known", "already imported", "known transaction"]) {
        Said::Taken
    } else if has(&["nonce too low", "nonce is too low"]) {
        Said::Refused(Refusal::NonceUsed, error)
    } else if has(&[
        "underpriced",
        "less than block base fee",
        "tip cap below",
        "gas price too low",
        "below minimum required",
    ]) {
        Said::Refused(Refusal::TooCheap, error)
    } else if has(&["insufficient funds"]) {
        Said::Refused(Refusal::NoMoney, error)
    } else if has(&[
        "intrinsic gas",
        "exceeds block gas limit",
        "gas limit",
        "oversized",
        "pool is full",
        "exceeds the configured cap",
        "invalid",
    ]) {
        Said::Refused(Refusal::Other, error)
    } else {
        Said::Unknown(error)
    }
}

fn dearer(price: u128) -> u128 {
    price + price / 4 + 1
}

fn enough(price: u128) -> u128 {
    price + price / 10 + 1
}

fn replaces(price: u128, former: u128) -> bool {
    price * 10 >= former * 11
}

fn unsigned(raw: &[u8]) -> anyhow::Result<TransactionRequest> {
    let mut raw = raw;
    Ok(TxEnvelope::decode_2718(&mut raw)
        .map_err(|e| anyhow::anyhow!("a transaction of the wallet cannot be read: {e}"))?
        .into())
}

struct Ledger {
    mined: u64,
    given: u64,
    next: u64,
    open: Vec<Sent>,
}

fn is_the_same_call(sent: &Sent, tx: &TransactionRequest) -> bool {
    !sent.void
        && unsigned(&sent.raw)
            .is_ok_and(|had| had.to == tx.to && had.input.input() == tx.input.input())
}

pub struct Wallet<T, P> {
    provider: P,
    signer: EthereumWallet,
    address: Address,
    tip: u128,
    most: u128,
    lock: NonceLock,
    book: Arc<dyn WalletBook>,
    chain_id: tokio::sync::OnceCell<u64>,
    _t: PhantomData<T>,
}

impl<T, P> Wallet<T, P>
where
    T: Transport + Clone + Send + Sync,
    P: Provider<T> + Clone + Send + Sync + 'static,
{
    pub fn new(
        provider: P,
        signer: EthereumWallet,
        address: Address,
        (tip, most): (u128, u128),
        lock: NonceLock,
        book: Arc<dyn WalletBook>,
    ) -> Self {
        Self {
            provider,
            signer,
            address,
            tip,
            most,
            lock,
            book,
            chain_id: tokio::sync::OnceCell::new(),
            _t: PhantomData,
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub async fn send_beside(
        &self,
        what: &'static str,
        tx: TransactionRequest,
        most_open: usize,
    ) -> anyhow::Result<TxHash> {
        let sent = self
            .lock
            .hold(self.address.as_slice(), what, SUBMIT_TIMEOUT, || {
                self.send_next(what, tx, most_open)
            })
            .await?;
        Ok(sent?)
    }

    pub async fn send(&self, what: &'static str, tx: TransactionRequest) -> anyhow::Result<TxHash> {
        let until = tokio::time::Instant::now() + ROOM_WAIT;
        let mut full = self.book.open().await?.len() >= MOST_OPEN;
        loop {
            while full && tokio::time::Instant::now() < until {
                tokio::time::sleep(LOOK_FOR_ROOM).await;
                full = self.ledger().await.map_or(true, |l| l.open.len() >= MOST_OPEN);
            }
            match self.send_beside(what, tx.clone(), MOST_OPEN).await {
                Err(error) if error.is::<NoRoom>() && tokio::time::Instant::now() < until => full = true,
                sent => return sent,
            }
        }
    }

    pub async fn is_out(&self, what: &str, tx: &TransactionRequest) -> anyhow::Result<Option<(TxHash, u128)>> {
        let open = self.book.open().await?;
        let concerns = |s: &Sent| unsigned(&s.raw).ok().as_ref().and_then(first_argument);
        let mut of_it = open.iter().filter(|s| s.what == what && concerns(s) == first_argument(tx));
        let newest = of_it.next_back().filter(|s| is_the_same_call(s, tx));
        Ok(newest.and_then(|s| Some((*s.hashes.last()?, unsigned(&s.raw).ok()?.gas?.into()))))
    }

    pub async fn tip_now(&self) -> anyhow::Result<u128> {
        let Ledger { open, .. } = self.ledger().await?;
        Ok(self.price_now(&open).await?.0)
    }

    pub async fn send_if<E, F, Fut>(
        &self,
        what: &'static str,
        tx: TransactionRequest,
        may: F,
    ) -> anyhow::Result<Result<TxHash, E>>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = anyhow::Result<Result<(), E>>> + Send,
        E: From<NoRoom> + Send,
    {
        self.lock
            .hold(
                self.address.as_slice(),
                what,
                SUBMIT_TIMEOUT,
                || async move {
                    match may().await? {
                        Err(no) => Ok(Err(no)),
                        Ok(()) => {
                            let sent = self.send_next(what, tx, MOST_OPEN_SAVES).await?;
                            Ok(sent.map_err(E::from))
                        }
                    }
                },
            )
            .await
    }

    async fn ledger(&self) -> anyhow::Result<Ledger> {
        let (mined, given) = tokio::join!(
            async { self.provider.get_transaction_count(self.address).await },
            async { self.provider.get_transaction_count(self.address).pending().await },
        );
        let (mined, given) = (mined?, given?);
        let mut open = self.book.known(mined).await?;
        let mined = open
            .iter()
            .filter(|s| s.settled_at.is_some())
            .map(|s| s.nonce + 1)
            .fold(mined, u64::max);
        let next = open.last().map_or(0, |s| s.nonce + 1).max(given).max(mined);
        open.retain(|s| s.nonce >= mined);
        Ok(Ledger {
            mined,
            given,
            next,
            open,
        })
    }

    async fn sign(
        &self,
        tx: TransactionRequest,
        (tip, most): (u128, u128),
    ) -> anyhow::Result<(Vec<u8>, TxHash)> {
        let chain_id = *self
            .chain_id
            .get_or_try_init(|| async { self.provider.get_chain_id().await })
            .await?;
        let signed = tx
            .with_chain_id(chain_id)
            .with_max_priority_fee_per_gas(tip)
            .with_max_fee_per_gas(most.max(tip))
            .build(&self.signer)
            .await
            .map_err(|e| anyhow::anyhow!("the transaction cannot be signed: {e}"))?;
        Ok((signed.encoded_2718(), *signed.tx_hash()))
    }

    async fn broadcast(&self, raw: &[u8]) -> Said {
        said(self.provider.send_raw_transaction(raw).await.map(|_| ()))
    }

    async fn usual(&self) -> anyhow::Result<u128> {
        Ok(self
            .provider
            .get_max_priority_fee_per_gas()
            .await?
            .max(self.tip))
    }

    fn limit(&self) -> u128 {
        self.most.max(self.tip) * TIMES_THE_USUAL
    }

    async fn price_now(&self, open: &[Sent]) -> anyhow::Result<Price> {
        let lately = self
            .book
            .raised_since(clock::now() - Age::seconds(STAYS_DEAR_SECS))
            .await?;
        let raised = open.iter().filter(|s| s.was_raised()).map(Sent::price);
        let (tip, most) = raised.chain(lately).fold((self.tip, self.most), dearest);
        Ok((tip.min(self.limit()), most.min(self.limit())))
    }

    fn dearer_than(&self, (tip, most): Price, usual: u128) -> Price {
        let at_most = (usual * TIMES_THE_USUAL).min(self.limit());
        let tip = dearer(tip).max(usual).min(at_most);
        (tip, enough(most).max(tip))
    }

    async fn send_next(
        &self,
        what: &'static str,
        tx: TransactionRequest,
        most_open: usize,
    ) -> anyhow::Result<Result<TxHash, NoRoom>> {
        let mut raised = None;
        let mut hashes = vec![];
        let mut tries = 0;
        loop {
            tries += 1;
            let Ledger {
                given,
                next: nonce,
                open,
                ..
            } = self.ledger().await?;
            for sent in open.iter().filter(|s| s.nonce >= given) {
                self.broadcast(&sent.raw).await;
            }
            if let Some(hash) = open
                .iter()
                .find(|s| is_the_same_call(s, &tx))
                .and_then(|s| s.hashes.last())
            {
                return Ok(Ok(*hash));
            }
            if open.len() >= most_open {
                return Ok(Err(NoRoom(open.len())));
            }
            let price = match raised {
                Some(price) => price,
                None => self.price_now(&open).await?,
            };
            let (raw, hash) = self.sign(tx.clone().with_nonce(nonce), price).await?;
            hashes.push(hash);
            self.book
                .write(&Sent {
                    nonce,
                    what: what.to_string(),
                    raw: raw.clone(),
                    hashes: hashes.clone(),
                    void: false,
                    tip: price.0,
                    most: price.1,
                    priced_at: clock::now(),
                    settled_at: None,
                    settled_block: None,
                })
                .await?;
            match self.broadcast(&raw).await {
                Said::Taken => return Ok(Ok(hash)),
                Said::Nothing(error) | Said::Unknown(error) => {
                    tracing::warn!(what, nonce, ?hash, %error, "no clear answer to a transaction; it is sent again until it is mined");
                    return Ok(Ok(hash));
                }
                Said::Refused(refusal, error) => {
                    self.book.strike(nonce).await?;
                    match refusal {
                        Refusal::NonceUsed if tries < TRIES => {
                            hashes.pop();
                            tokio::time::sleep(Duration::from_secs(1)).await
                        }
                        Refusal::TooCheap if tries < TRIES => {
                            let next = self.dearer_than(price, self.usual().await?);
                            if next.0 <= price.0 {
                                return Err(decode_err(error));
                            }
                            tracing::warn!(what, nonce, tip = next.0, %error, "the chain asks for a higher price");
                            raised = Some(next);
                        }
                        _ => return Err(decode_err(error)),
                    }
                }
            }
        }
    }

    pub async fn outcome(
        &self,
        tx_hash: TxHash,
        receipt_of: impl Fn(TxHash, &TransactionReceipt) -> crate::types::ReceiptSummary,
    ) -> anyhow::Result<Option<TransactionOutcome>> {
        let Some(sent) = self.book.find(tx_hash).await? else {
            return Ok(None);
        };
        for hash in sent.hashes.iter().rev() {
            if let Some(receipt) = self.provider.get_transaction_receipt(*hash).await? {
                if sent.settled_at.is_none() {
                    let block = receipt.block_number.unwrap_or(u64::MAX);
                    self.book.settle(sent.nonce + 1, block, clock::now()).await?;
                }
                return Ok(Some(TransactionOutcome::Mined(receipt_of(*hash, &receipt))));
            }
        }
        let lost = sent
            .settled_at
            .is_some_and(|at| (clock::now() - at).num_seconds() > LOST_AFTER_SECS);
        Ok(Some(if lost {
            TransactionOutcome::Unknown
        } else {
            TransactionOutcome::Pending
        }))
    }

    pub async fn tend(&self, before: Option<Stuck>) -> anyhow::Result<Tended> {
        let block = self.provider.get_block_number().await?;
        let counted = self.provider.get_transaction_count(self.address).number(block);
        let counted = match counted.await {
            Ok(counted) => Some(counted),
            Err(error) => {
                tracing::warn!(block, %error, "a chain node cannot count the transactions of the attestor's wallet at a block");
                None
            }
        };
        if let Some(counted) = counted {
            self.open_what_was_taken_back(counted, block).await?;
            self.book.settle(counted, block, clock::now()).await?;
        }
        self.book.forget(clock::now() - Age::days(KEPT_DAYS)).await?;
        let Ledger {
            mined: seen,
            next: end,
            open,
            ..
        } = self.ledger().await?;
        let an_older_view = |s: &Stuck| counted.is_none() || block < s.block;
        let mined = seen
            .max(counted.unwrap_or(0))
            .max(before.filter(an_older_view).map_or(0, |s| s.nonce));
        if end <= mined {
            return Ok(Tended::default());
        }
        let instant = tokio::time::Instant::now();
        let mut stuck = before.filter(|s| s.nonce == mined).unwrap_or(Stuck {
            nonce: mined,
            block,
            since: instant,
            refused_at: None,
            refused_for: Duration::ZERO,
        });
        let first = open.first().filter(|s| s.nonce == mined);
        let mut first_is_refused = first.is_none().then_some(true);
        for sent in open.iter().take(AT_ONCE) {
            let refused = match self.broadcast(&sent.raw).await {
                Said::Taken => Some(false),
                Said::Nothing(error) => {
                    tracing::warn!(nonce = sent.nonce, what = %sent.what, %error, "no answer to a transaction of the attestor's wallet");
                    None
                }
                Said::Unknown(error) | Said::Refused(Refusal::Other, error) => {
                    tracing::warn!(nonce = sent.nonce, what = %sent.what, %error, "a transaction of the attestor's wallet is refused");
                    Some(true)
                }
                Said::Refused(_, error) => {
                    tracing::warn!(nonce = sent.nonce, what = %sent.what, %error, "a transaction of the attestor's wallet is refused for now");
                    Some(false)
                }
            };
            if sent.nonce == mined {
                first_is_refused = refused;
            }
        }
        let refused_before = stuck.refused_at.map_or(Duration::ZERO, |at| (instant - at).min(BETWEEN_TWO_LOOKS));
        stuck.refused_for = match first_is_refused {
            Some(true) => stuck.refused_for + refused_before,
            Some(false) => Duration::ZERO,
            None => stuck.refused_for,
        };
        stuck.refused_at = match first_is_refused {
            Some(true) => Some(instant),
            Some(false) => None,
            None => stuck.refused_at,
        };
        let mut tended = Tended {
            pending: end - mined,
            ..Tended::default()
        };
        if first.is_some_and(|s| s.void && !self.is_empty(s)) {
            self.give_way(mined).await?;
        } else if instant - stuck.since >= HANGS_AFTER && block >= stuck.block + HANGS_AFTER_BLOCKS {
            tended.hangs = match self.raise(mined).await? {
                Raised::FirstIsOut | Raised::NotNow => false,
                Raised::FirstIsNot => stuck.refused_for < VOID_AFTER || !self.give_way(mined).await?,
            };
            (stuck.since, stuck.block) = (instant, block);
        }
        tended.stuck = Some(stuck);
        Ok(tended)
    }

    async fn open_what_was_taken_back(&self, counted: u64, block: u64) -> anyhow::Result<()> {
        let sure = block.saturating_sub(SURE_AFTER_BLOCKS);
        let reopened = self.book.reopen(counted, sure).await?;
        if reopened > 0 {
            tracing::error!(block, counted, reopened, "the chain has gone back; transactions of the attestor's wallet that it no longer has are sent again");
        }
        Ok(())
    }

    async fn raise(&self, first: u64) -> anyhow::Result<Raised> {
        self.lock
            .hold(self.address.as_slice(), "raise the price", SUBMIT_TIMEOUT, || async move {
                let Ledger { mined, open, .. } = self.ledger().await?;
                let fresh = Age::from_std(PRICED_LATELY).unwrap_or_default();
                let of_the_first = open.iter().find(|s| s.nonce == first);
                if mined > first || of_the_first.is_some_and(|s| clock::now() - s.priced_at < fresh) {
                    return Ok(Raised::NotNow);
                }
                if of_the_first.is_none() {
                    return Ok(Raised::FirstIsNot);
                }
                let usual = self.usual().await?;
                let calls = open.iter().filter(|s| !s.void).map(Sent::price);
                let now = calls.fold(self.price_now(&open).await?, dearest);
                let mut money = self.provider.get_balance(self.address).await?;
                let mut answer = Raised::FirstIsNot;
                let mut raised = 0;
                for sent in open.iter().filter(|s| s.nonce >= first).take(AT_ONCE) {
                    let tx = unsigned(&sent.raw)?;
                    let from = if sent.void { dearest(now, sent.price()) } else { now };
                    let price = self.dearer_than(from, usual);
                    let is_dearer = replaces(price.0, sent.tip) && replaces(price.1, sent.most);
                    let cost = cost_of(&tx, if is_dearer { price } else { sent.price() });
                    let Some(rest) = money.checked_sub(cost) else {
                        tracing::warn!(nonce = sent.nonce, tip = price.0, "the attestor's wallet cannot pay the higher price for this and what comes after it");
                        break;
                    };
                    money = rest;
                    if !is_dearer {
                        continue;
                    }
                    if self.again(sent, tx, price).await? {
                        raised += 1;
                        if sent.nonce == first {
                            answer = Raised::FirstIsOut;
                        }
                    }
                }
                if raised > 0 {
                    let tip = self.dearer_than(now, usual).0;
                    tracing::warn!(nonce = first, raised, tip, "transactions of the attestor's wallet hung; they were sent again at a higher price");
                }
                Ok(answer)
            })
            .await
    }

    async fn again(&self, sent: &Sent, tx: TransactionRequest, price: Price) -> anyhow::Result<bool> {
        let (raw, hash) = self.sign(tx, price).await?;
        let mut next = Sent {
            raw,
            tip: price.0,
            most: price.1,
            priced_at: clock::now(),
            ..sent.clone()
        };
        if !next.void {
            next.hashes.push(hash);
        }
        self.book.write(&next).await?;
        match self.broadcast(&next.raw).await {
            Said::Taken | Said::Nothing(_) => return Ok(true),
            Said::Unknown(error) => {
                tracing::warn!(nonce = sent.nonce, tip = price.0, %error, "no clear answer to a hanging transaction at a higher price");
            }
            Said::Refused(refusal, error) => {
                if refusal != Refusal::NonceUsed {
                    tracing::warn!(nonce = sent.nonce, tip = price.0, %error, "a hanging transaction could not be made dearer");
                }
                self.book.write(sent).await?;
            }
        }
        Ok(false)
    }

    async fn give_way(&self, first: u64) -> anyhow::Result<bool> {
        self.lock
            .hold(self.address.as_slice(), "an empty transaction", SUBMIT_TIMEOUT, || async move {
                let Ledger { mined, open, .. } = self.ledger().await?;
                if mined > first {
                    return Ok(true);
                }
                let known = open.iter().find(|s| s.nonce == first);
                let fresh = Age::from_std(PRICED_LATELY).unwrap_or_default();
                if known.is_some_and(|s| self.is_empty(s) && clock::now() - s.priced_at < fresh) {
                    return Ok(true);
                }
                let now = self.price_now(&open).await?;
                let mut price = match known {
                    Some(s) => dearest(now, (dearer(s.tip), dearer(s.most))),
                    None => self.dearer_than(now, self.usual().await?),
                };
                let mut tries = 0;
                let raw = loop {
                    let (raw, _) = self.sign(self.empty(first), price).await?;
                    tries += 1;
                    match self.broadcast(&raw).await {
                        Said::Taken => break raw,
                        Said::Refused(Refusal::TooCheap, _) if tries < TRIES => {
                            price = (dearer(price.0), dearer(price.1));
                        }
                        Said::Nothing(error) | Said::Unknown(error) | Said::Refused(_, error) => {
                            tracing::warn!(nonce = first, tip = price.0, %error, "an empty transaction is not taken either; everything stays as it is");
                            return Ok(false);
                        }
                    }
                };
                let what = known.map_or("nothing", |s| s.what.as_str());
                let concerns = known.and_then(|s| unsigned(&s.raw).ok()).and_then(|tx| first_argument(&tx));
                tracing::error!(nonce = first, what, ?concerns, "no node takes this transaction of the attestor's wallet; an empty one has taken its place");
                self.book
                    .write(&Sent {
                        nonce: first,
                        what: what.to_string(),
                        raw,
                        hashes: known.map_or_else(Vec::new, |s| s.hashes.clone()),
                        void: true,
                        tip: price.0,
                        most: price.1,
                        priced_at: clock::now(),
                        settled_at: None,
                        settled_block: None,
                    })
                    .await?;
                Ok(true)
            })
            .await
    }

    fn empty(&self, nonce: u64) -> TransactionRequest {
        TransactionRequest::default()
            .with_from(self.address)
            .with_to(self.address)
            .with_nonce(nonce)
            .with_gas_limit(VOID_GAS)
    }

    fn is_empty(&self, sent: &Sent) -> bool {
        unsigned(&sent.raw).is_ok_and(|tx| tx.to == Some(TxKind::Call(self.address)))
    }
}

enum Raised {
    FirstIsOut,
    FirstIsNot,
    NotNow,
}

fn cost_of(tx: &TransactionRequest, price: Price) -> U256 {
    U256::from(price.1) * U256::from(tx.gas.unwrap_or_default()) + tx.value.unwrap_or_default()
}

fn first_argument(tx: &TransactionRequest) -> Option<U256> {
    tx.input.input()?.get(4..36).map(U256::from_be_slice)
}

#[derive(Default)]
pub struct InMemoryBook {
    sent: Mutex<BTreeMap<u64, Sent>>,
}

impl InMemoryBook {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    pub fn all(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().values().cloned().collect()
    }
}

#[async_trait]
impl WalletBook for InMemoryBook {
    async fn write(&self, sent: &Sent) -> anyhow::Result<()> {
        self.sent.lock().unwrap().insert(sent.nonce, sent.clone());
        Ok(())
    }

    async fn strike(&self, nonce: u64) -> anyhow::Result<()> {
        self.sent.lock().unwrap().remove(&nonce);
        Ok(())
    }

    async fn known(&self, from: u64) -> anyhow::Result<Vec<Sent>> {
        Ok(self
            .sent
            .lock()
            .unwrap()
            .range(from..)
            .map(|(_, s)| s.clone())
            .collect())
    }

    async fn open(&self) -> anyhow::Result<Vec<Sent>> {
        Ok(self.all().into_iter().filter(|s| s.settled_at.is_none()).collect())
    }

    async fn find(&self, hash: TxHash) -> anyhow::Result<Option<Sent>> {
        Ok(self
            .sent
            .lock()
            .unwrap()
            .values()
            .find(|s| s.hashes.contains(&hash))
            .cloned())
    }

    async fn settle(&self, below: u64, block: u64, now: DateTime<Utc>) -> anyhow::Result<()> {
        for sent in self.sent.lock().unwrap().range_mut(..below).map(|(_, s)| s) {
            if sent.settled_at.is_none() {
                (sent.settled_at, sent.settled_block) = (Some(now), (block < u64::MAX).then_some(block));
            }
        }
        Ok(())
    }

    async fn reopen(&self, from: u64, settled_by: u64) -> anyhow::Result<u64> {
        let mut reopened = 0;
        for sent in self.sent.lock().unwrap().range_mut(from..).map(|(_, s)| s) {
            if sent.settled_block.is_some_and(|b| b <= settled_by) {
                (sent.settled_at, sent.settled_block) = (None, None);
                reopened += 1;
            }
        }
        Ok(reopened)
    }

    async fn raised_since(&self, since: DateTime<Utc>) -> anyhow::Result<Option<(u128, u128)>> {
        Ok(self
            .sent
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.was_raised() && s.settled_at.is_some_and(|at| at > since))
            .map(|s| (s.tip, s.most))
            .reduce(|(t, m), (tip, most)| (t.max(tip), m.max(most))))
    }

    async fn forget(&self, before: DateTime<Utc>) -> anyhow::Result<()> {
        self.sent
            .lock()
            .unwrap()
            .retain(|_, s| s.settled_at.is_none_or(|at| at >= before));
        Ok(())
    }
}

pub struct PostgresBook {
    pool: PgPool,
    sender: Address,
}

impl PostgresBook {
    pub fn new(pool: PgPool, sender: Address) -> Arc<Self> {
        Arc::new(Self { pool, sender })
    }
}

fn price_of(row: &PgRow, column: &str) -> anyhow::Result<u128> {
    Ok(row.try_get::<String, _>(column)?.parse()?)
}

fn sent_of(row: PgRow) -> anyhow::Result<Sent> {
    Ok(Sent {
        nonce: u64::try_from(row.try_get::<i64, _>("nonce")?)?,
        what: row.try_get("what")?,
        raw: row.try_get("raw")?,
        hashes: row
            .try_get::<Vec<Vec<u8>>, _>("hashes")?
            .iter()
            .map(|h| B256::try_from(h.as_slice()))
            .collect::<Result<_, _>>()?,
        void: row.try_get("void")?,
        tip: price_of(&row, "tip")?,
        most: price_of(&row, "most")?,
        priced_at: row.try_get("priced_at")?,
        settled_at: row.try_get("settled_at")?,
        settled_block: row
            .try_get::<Option<i64>, _>("settled_block")?
            .map(u64::try_from)
            .transpose()?,
    })
}

const COLUMNS: &str =
    "nonce, what, raw, hashes, void, tip::text AS tip, most::text AS most, priced_at, settled_at, settled_block";

#[async_trait]
impl WalletBook for PostgresBook {
    async fn write(&self, sent: &Sent) -> anyhow::Result<()> {
        let hashes: Vec<&[u8]> = sent.hashes.iter().map(|h| h.as_slice()).collect();
        sqlx::query(
            r#"INSERT INTO wallet_transactions (sender, nonce, what, raw, hashes, void, tip, most, priced_at, settled_at, settled_block)
               VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, $8::numeric, $9, $10, $11)
               ON CONFLICT (sender, nonce) DO UPDATE
                 SET what = EXCLUDED.what, raw = EXCLUDED.raw, hashes = EXCLUDED.hashes, void = EXCLUDED.void,
                     tip = EXCLUDED.tip, most = EXCLUDED.most, priced_at = EXCLUDED.priced_at, settled_at = EXCLUDED.settled_at,
                     settled_block = EXCLUDED.settled_block"#,
        )
        .bind(self.sender.as_slice())
        .bind(i64::try_from(sent.nonce)?)
        .bind(&sent.what)
        .bind(&sent.raw)
        .bind(&hashes)
        .bind(sent.void)
        .bind(sent.tip.to_string())
        .bind(sent.most.to_string())
        .bind(sent.priced_at)
        .bind(sent.settled_at)
        .bind(sent.settled_block.map(i64::try_from).transpose()?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn strike(&self, nonce: u64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM wallet_transactions WHERE sender = $1 AND nonce = $2")
            .bind(self.sender.as_slice())
            .bind(i64::try_from(nonce)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn known(&self, from: u64) -> anyhow::Result<Vec<Sent>> {
        sqlx::query(&format!(
            "SELECT {COLUMNS} FROM wallet_transactions WHERE sender = $1 AND nonce >= $2 ORDER BY nonce"
        ))
        .bind(self.sender.as_slice())
        .bind(i64::try_from(from)?)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(sent_of)
        .collect()
    }

    async fn open(&self) -> anyhow::Result<Vec<Sent>> {
        sqlx::query(&format!(
            "SELECT {COLUMNS} FROM wallet_transactions WHERE sender = $1 AND settled_at IS NULL ORDER BY nonce"
        ))
        .bind(self.sender.as_slice())
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(sent_of)
        .collect()
    }

    async fn find(&self, hash: TxHash) -> anyhow::Result<Option<Sent>> {
        sqlx::query(&format!(
            "SELECT {COLUMNS} FROM wallet_transactions WHERE sender = $1 AND hashes @> ARRAY[$2::bytea]"
        ))
        .bind(self.sender.as_slice())
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .map(sent_of)
        .transpose()
    }

    async fn settle(&self, below: u64, block: u64, now: DateTime<Utc>) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE wallet_transactions SET settled_at = $3, settled_block = $4
               WHERE sender = $1 AND nonce < $2 AND settled_at IS NULL"#,
        )
        .bind(self.sender.as_slice())
        .bind(i64::try_from(below)?)
        .bind(now)
        .bind(i64::try_from(block).ok())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn reopen(&self, from: u64, settled_by: u64) -> anyhow::Result<u64> {
        let reopened = sqlx::query(
            r#"UPDATE wallet_transactions SET settled_at = NULL, settled_block = NULL
               WHERE sender = $1 AND nonce >= $2 AND settled_block <= $3"#,
        )
        .bind(self.sender.as_slice())
        .bind(i64::try_from(from)?)
        .bind(i64::try_from(settled_by)?)
        .execute(&self.pool)
        .await?;
        Ok(reopened.rows_affected())
    }

    async fn raised_since(&self, since: DateTime<Utc>) -> anyhow::Result<Option<(u128, u128)>> {
        let row = sqlx::query(
            "SELECT max(tip)::text AS tip, max(most)::text AS most FROM wallet_transactions
             WHERE sender = $1 AND settled_at > $2 AND cardinality(hashes) > 1 AND NOT void HAVING count(*) > 0",
        )
        .bind(self.sender.as_slice())
        .bind(since)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| Ok((price_of(&row, "tip")?, price_of(&row, "most")?)))
            .transpose()
    }

    async fn forget(&self, before: DateTime<Utc>) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM wallet_transactions WHERE sender = $1 AND settled_at < $2")
            .bind(self.sender.as_slice())
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
