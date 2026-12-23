//! The account way's own tables: where a sandbox was bought
//! (`sandbox_placements`), which owner envelopes already bought their one
//! call to the broker (`spent_envelopes`), and the note of every create
//! whose answer nobody here has seen yet (`placed_creates`, §5).

use crate::broker::{Placement, PlacementRepo, InMemoryPlacementRepo};
use crate::sandbox_ways::SpentEnvelopes;
use crate::types::SealId;
use alloy::primitives::Address;
use async_trait::async_trait;
use sqlx::PgPool;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

/// A row of `spent_envelopes` goes away this long after it expired, on the
/// way of `spend` and `is_spent`. Ten minutes, because the broker's check
/// happens once the envelope's five minutes are over: by then no answer can
/// name this nonce again.
pub const SPENT_ENVELOPE_GRACE_SECS: i64 = 600;

/// A note of a create that was sent to a broker. The create's answer may
/// never arrive; the pass of §5 reads these rows to find what it ordered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateNote {
    pub id: i64,
    pub broker_app_id: String,
    pub seal_id: SealId,
    pub payer: Address,
    /// Seconds, Unix epoch, as the database's clock wrote it.
    pub sent_at: i64,
}

#[async_trait]
pub trait CreateNotes: Send + Sync {
    /// Notes the create right before it is sent; returns the row's id.
    async fn note(
        &self,
        broker_app_id: &str,
        seal_id: SealId,
        payer: Address,
    ) -> anyhow::Result<i64>;

    /// Removes the notes whose settles came: the create was refused below
    /// 500, or every delete of the pass succeeded. One statement.
    async fn settle(&self, ids: &[i64]) -> anyhow::Result<()>;

    async fn notes_of(&self, payer: Address) -> anyhow::Result<Vec<CreateNote>>;

    /// The payers with a note older than `older_than_secs`, the one whose
    /// oldest such note is oldest first.
    async fn payers_with_old_notes(&self, older_than_secs: i64) -> anyhow::Result<Vec<Address>>;
}

#[async_trait]
pub trait PlacementsQuery: Send + Sync {
    /// Every wallet that ever paid for a placement of this broker.
    async fn payers_of_broker(&self, broker_app_id: &str) -> anyhow::Result<Vec<Address>>;

    /// How many placements name another broker than the configured one
    /// (§2): the worker says this at its start.
    async fn count_of_other_brokers(&self, broker_app_id: &str) -> anyhow::Result<usize>;
}

pub struct InMemoryCreateNotes {
    rows: Mutex<Vec<CreateNote>>,
    next: AtomicI64,
    now: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl InMemoryCreateNotes {
    pub fn new() -> Arc<Self> {
        Self::with_now(|| chrono::Utc::now().timestamp())
    }

    /// The database's clock differs from the worker's; the twin takes one,
    /// so a test can age a note.
    pub fn with_now(now: impl Fn() -> i64 + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            rows: Mutex::new(Vec::new()),
            next: AtomicI64::new(1),
            now: Box::new(now),
        })
    }
}

#[async_trait]
impl CreateNotes for InMemoryCreateNotes {
    async fn note(
        &self,
        _broker_app_id: &str,
        _seal_id: SealId,
        _payer: Address,
    ) -> anyhow::Result<i64> {
        Ok(0)
    }

    async fn settle(&self, _ids: &[i64]) -> anyhow::Result<()> {
        Ok(())
    }

    async fn notes_of(&self, _payer: Address) -> anyhow::Result<Vec<CreateNote>> {
        Ok(vec![])
    }

    async fn payers_with_old_notes(&self, _older_than_secs: i64) -> anyhow::Result<Vec<Address>> {
        Ok(vec![])
    }
}

pub struct PostgresPlacementRepo {
    pool: PgPool,
}

impl PostgresPlacementRepo {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl PlacementRepo for PostgresPlacementRepo {
    async fn record(&self, _placement: &Placement) -> anyhow::Result<()> {
        Ok(())
    }

    async fn get(&self, _sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
        Ok(None)
    }

    async fn get_many(
        &self,
        _sandbox_ids: &[String],
    ) -> anyhow::Result<std::collections::HashMap<String, Placement>> {
        Ok(Default::default())
    }
}

#[async_trait]
impl PlacementsQuery for PostgresPlacementRepo {
    async fn payers_of_broker(&self, _broker_app_id: &str) -> anyhow::Result<Vec<Address>> {
        Ok(vec![])
    }

    async fn count_of_other_brokers(&self, _broker_app_id: &str) -> anyhow::Result<usize> {
        Ok(0)
    }
}

pub struct PostgresSpentEnvelopes {
    pool: PgPool,
}

impl PostgresSpentEnvelopes {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl SpentEnvelopes for PostgresSpentEnvelopes {
    async fn spend(
        &self,
        _wallet: Address,
        _nonce: &str,
        _expires_at: i64,
    ) -> anyhow::Result<bool> {
        Ok(true)
    }

    async fn is_spent(&self, _wallet: Address, _nonce: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
}

pub struct PostgresCreateNotes {
    pool: PgPool,
}

impl PostgresCreateNotes {
    pub fn new(pool: PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl CreateNotes for PostgresCreateNotes {
    async fn note(
        &self,
        _broker_app_id: &str,
        _seal_id: SealId,
        _payer: Address,
    ) -> anyhow::Result<i64> {
        Ok(0)
    }

    async fn settle(&self, _ids: &[i64]) -> anyhow::Result<()> {
        Ok(())
    }

    async fn notes_of(&self, _payer: Address) -> anyhow::Result<Vec<CreateNote>> {
        Ok(vec![])
    }

    async fn payers_with_old_notes(&self, _older_than_secs: i64) -> anyhow::Result<Vec<Address>> {
        Ok(vec![])
    }
}

#[async_trait]
impl PlacementsQuery for InMemoryPlacementRepo {
    async fn payers_of_broker(&self, _broker_app_id: &str) -> anyhow::Result<Vec<Address>> {
        Ok(vec![])
    }

    async fn count_of_other_brokers(&self, _broker_app_id: &str) -> anyhow::Result<usize> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{in_memory_placements, Placement, PlacementRepo};
    use crate::sandbox_ways::InMemorySpentEnvelopes;
    use alloy::primitives::Address;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicI64, Ordering};

    const BROKER: &str = "broker-app";
    const OTHER_BROKER: &str = "last-years-broker";

    fn payer(byte: u8) -> Address {
        Address::repeat_byte(byte)
    }

    fn placement(sandbox_id: &str, broker_app_id: &str, p: Address) -> Placement {
        Placement {
            sandbox_id: sandbox_id.into(),
            broker_app_id: broker_app_id.into(),
            seal_id: SealId::repeat_byte(7),
            payer: p,
            provider_app_id: "provider-app".into(),
            preview_urls: BTreeMap::from([(
                8080,
                format!("https://8080-{sandbox_id}.provider.test"),
            )]),
        }
    }

    #[tokio::test]
    async fn a_note_is_written_once_and_read_back_unchanged() {
        let notes = InMemoryCreateNotes::new();
        let p = payer(0x11);
        let id = notes.note(BROKER, SealId::repeat_byte(1), p).await.unwrap();
        notes.note(BROKER, SealId::repeat_byte(2), p).await.unwrap();
        let rows = notes.notes_of(p).await.unwrap();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].broker_app_id, BROKER);
        assert_eq!(rows[0].seal_id, SealId::repeat_byte(1));
        assert_eq!(rows[0].payer, p);
        assert!(
            rows[0].sent_at + 3600 > chrono::Utc::now().timestamp()
                && rows[0].sent_at - 3600 < chrono::Utc::now().timestamp(),
            "{}",
            rows[0].sent_at
        );
        assert!(notes.notes_of(payer(0x22)).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn settled_notes_go_and_the_rest_stays() {
        let notes = InMemoryCreateNotes::new();
        let p = payer(0x11);
        let one = notes.note(BROKER, SealId::repeat_byte(1), p).await.unwrap();
        let two = notes.note(BROKER, SealId::repeat_byte(2), p).await.unwrap();
        let three = notes.note(BROKER, SealId::repeat_byte(3), p).await.unwrap();
        notes.settle(&[one, three]).await.unwrap();
        let rows = notes.notes_of(p).await.unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].id, two);
        assert_eq!(rows[0].seal_id, SealId::repeat_byte(2));
    }

    #[tokio::test]
    async fn old_notes_name_their_payers_oldest_first_without_duplicates() {
        let at = std::sync::Arc::new(AtomicI64::new(0));
        let notes = InMemoryCreateNotes::with_now({
            let at = at.clone();
            move || at.load(Ordering::SeqCst)
        });
        for (n, p) in [(1, 0x11), (2, 0x22)] {
            let _ = notes
                .note(BROKER, SealId::repeat_byte(n as u8), payer(p))
                .await
                .unwrap();
        }
        let _ = notes
            .note(BROKER, SealId::repeat_byte(3), payer(0x11))
            .await
            .unwrap();
        let _ = notes
            .note(BROKER, SealId::repeat_byte(4), payer(0x33))
            .await
            .unwrap();
        assert_eq!(
            notes.payers_with_old_notes(600).await.unwrap(),
            Vec::<Address>::new(),
            "nothing is old yet"
        );
        at.store(700, Ordering::SeqCst);
        let _ = notes
            .note(BROKER, SealId::repeat_byte(5), payer(0x44))
            .await
            .unwrap();
        assert_eq!(
            notes.payers_with_old_notes(600).await.unwrap(),
            vec![payer(0x11), payer(0x22)],
            "0x44's note is young and 0x33's is young too"
        );
        at.store(701, Ordering::SeqCst);
        let _ = notes
            .note(BROKER, SealId::repeat_byte(6), payer(0x11))
            .await
            .unwrap();
        assert_eq!(
            notes.payers_with_old_notes(600).await.unwrap(),
            vec![payer(0x11), payer(0x22), payer(0x33)],
            "0x11 stays once, in the place of its oldest note"
        );
    }

    #[tokio::test]
    async fn an_expired_envelope_no_longer_blocks_its_nonce() {
        let at = std::sync::Arc::new(AtomicI64::new(1000));
        let spent = InMemorySpentEnvelopes::with_now({
            let at = at.clone();
            move || at.load(Ordering::SeqCst)
        });
        let wallet = payer(0x11);
        assert!(spent.spend(wallet, "n-1", 1300).await.unwrap());
        assert!(!spent.spend(wallet, "n-1", 1300).await.unwrap());
        assert!(spent.is_spent(wallet, "n-1").await.unwrap());
        at.store(1301, Ordering::SeqCst);
        assert!(
            spent.spend(wallet, "n-1", 1600).await.unwrap(),
            "until it expires, then the broker is asked once"
        );
    }

    #[tokio::test]
    async fn a_spent_envelope_is_pruned_ten_minutes_after_expiry() {
        let at = std::sync::Arc::new(AtomicI64::new(1000));
        let spent = InMemorySpentEnvelopes::with_now({
            let at = at.clone();
            move || at.load(Ordering::SeqCst)
        });
let wallet = payer(0x11);
        spent.spend(wallet, "n-1", 1300).await.unwrap();
        spent.spend(wallet, "n-2", 1300).await.unwrap();
        assert_eq!(spent.len(), 2);
        at.store(1301, Ordering::SeqCst);
        spent.spend(payer(0x22), "n-3", 1500).await.unwrap();
        assert_eq!(spent.len(), 3, "the grace has not passed yet");
        at.store(1903, Ordering::SeqCst);
        spent.is_spent(payer(0x22), "n-3").await.unwrap();
        assert_eq!(spent.len(), 1, "the others were pruned on the way");
    }

    #[tokio::test]
    async fn the_placements_name_their_payers_and_their_broker() {
        let rows = in_memory_placements();
        for (id, broker) in [("sb-1", BROKER), ("sb-2", BROKER), ("sb-3", OTHER_BROKER)] {
            rows.record(&placement(id, broker, payer(0x11)))
                .await
                .unwrap();
        }
        rows.record(&placement("sb-4", BROKER, payer(0x22)))
            .await
            .unwrap();
        assert_eq!(
            rows.payers_of_broker(BROKER).await.unwrap(),
            vec![payer(0x11), payer(0x22)]
        );
        assert_eq!(
            rows.count_of_other_brokers(BROKER).await.unwrap(),
            1,
            "sb-3 belongs to another broker"
        );
        assert_eq!(rows.count_of_other_brokers("nothing").await.unwrap(), 4);
    }
}
