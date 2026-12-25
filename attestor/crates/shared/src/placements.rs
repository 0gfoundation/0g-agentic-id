//! The account way's own tables: where a sandbox was bought
//! (`sandbox_placements`), which owner envelopes already bought their one
//! call to the broker (`spent_envelopes`), and the note of every create
//! whose answer nobody here has seen yet (`placed_creates`).

use crate::broker::{Placement, PlacementRepo};
use crate::sandbox_ways::SpentEnvelopes;
use crate::types::SealId;
use alloy::primitives::Address;
use async_trait::async_trait;
use sqlx::PgPool;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(sqlx::FromRow)]
struct PlacementRow {
    sandbox_id: String,
    broker_app_id: String,
    seal_id: Vec<u8>,
    payer: String,
    provider_app_id: String,
    preview_urls: serde_json::Value,
    hourly_micros: Option<i64>,
    stopped_hourly_micros: Option<i64>,
}

impl TryInto<Placement> for PlacementRow {
    type Error = anyhow::Error;
    fn try_into(self) -> anyhow::Result<Placement> {
        Ok(Placement {
            sandbox_id: self.sandbox_id,
            broker_app_id: self.broker_app_id,
            seal_id: SealId::try_from(self.seal_id.as_slice())
                .map_err(|_| anyhow::anyhow!("a placement's seal id is not 32 bytes"))?,
            payer: self.payer.parse()?,
            provider_app_id: self.provider_app_id,
            preview_urls: serde_json::from_value(self.preview_urls)?,
            hourly_micros: self.hourly_micros,
            stopped_hourly_micros: self.stopped_hourly_micros,
        })
    }
}

#[derive(sqlx::FromRow)]
struct NoteRow {
    id: i64,
    broker_app_id: String,
    seal_id: Vec<u8>,
    payer: String,
    sent_at: i64,
    age_secs: i64,
}

impl TryInto<CreateNote> for NoteRow {
    type Error = anyhow::Error;
    fn try_into(self) -> anyhow::Result<CreateNote> {
        Ok(CreateNote {
            id: self.id,
            broker_app_id: self.broker_app_id,
            seal_id: SealId::try_from(self.seal_id.as_slice())
                .map_err(|_| anyhow::anyhow!("a note's seal id is not 32 bytes"))?,
            payer: self.payer.parse()?,
            sent_at: self.sent_at,
            age_secs: self.age_secs,
        })
    }
}

/// A row of `spent_envelopes` goes away this long after it expired, on the
/// way of `spend` and `is_spent`. Ten minutes, because the broker's check
/// happens once the envelope's five minutes are over: by then no answer can
/// name this nonce again.
pub const SPENT_ENVELOPE_GRACE_SECS: i64 = 600;

/// A note of a create that was sent to a broker. The create's answer may
/// never arrive; the worker's pass of lost creates reads these rows to find
/// what it ordered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateNote {
    pub id: i64,
    pub broker_app_id: String,
    pub seal_id: SealId,
    pub payer: Address,
    /// Right before the create went out, by the clock of the store.
    pub sent_at: i64,
    /// By the same clock.
    pub age_secs: i64,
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

    /// Removes these notes: what became of their creates is known.
    async fn settle(&self, ids: &[i64]) -> anyhow::Result<()>;

    async fn notes_of(&self, payer: Address) -> anyhow::Result<Vec<CreateNote>>;

    /// The payers with a note of a create at this broker that is at least
    /// `older_than_secs` old, the one with the oldest first.
    async fn payers_with_old_notes(
        &self,
        broker_app_id: &str,
        older_than_secs: i64,
    ) -> anyhow::Result<Vec<Address>>;

    /// How many creates noted for another broker are not settled.
    async fn count_at_other_brokers(&self, broker_app_id: &str) -> anyhow::Result<usize>;
}

#[async_trait]
pub trait PlacementsQuery: Send + Sync {
    /// Every wallet that ever paid for a placement of this broker.
    async fn payers_of_broker(&self, broker_app_id: &str) -> anyhow::Result<Vec<Address>>;

    /// The sandboxes bought at another broker, those that are gone included.
    async fn at_other_brokers(&self, broker_app_id: &str) -> anyhow::Result<Vec<String>>;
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
        broker_app_id: &str,
        seal_id: SealId,
        payer: Address,
    ) -> anyhow::Result<i64> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let note = CreateNote {
            id,
            broker_app_id: broker_app_id.into(),
            seal_id,
            payer,
            sent_at: (self.now)(),
            age_secs: 0,
        };
        self.rows.lock().unwrap().push(note);
        Ok(id)
    }

    async fn settle(&self, ids: &[i64]) -> anyhow::Result<()> {
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|note| !ids.contains(&note.id));
        Ok(())
    }

    async fn notes_of(&self, payer: Address) -> anyhow::Result<Vec<CreateNote>> {
        let now = (self.now)();
        let mut rows = self.rows.lock().unwrap().clone();
        rows.retain(|note| note.payer == payer);
        rows.sort_by_key(|note| (note.sent_at, note.id));
        for note in &mut rows {
            note.age_secs = now - note.sent_at;
        }
        Ok(rows)
    }

    async fn payers_with_old_notes(
        &self,
        broker_app_id: &str,
        older_than_secs: i64,
    ) -> anyhow::Result<Vec<Address>> {
        let now = (self.now)();
        let mut rows = self.rows.lock().unwrap().clone();
        rows.retain(|note| {
            note.broker_app_id == broker_app_id && now - note.sent_at >= older_than_secs
        });
        rows.sort_by_key(|note| (note.sent_at, note.payer));
        let mut payers = Vec::new();
        for note in rows {
            if !payers.contains(&note.payer) {
                payers.push(note.payer);
            }
        }
        Ok(payers)
    }

    async fn count_at_other_brokers(&self, broker_app_id: &str) -> anyhow::Result<usize> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .filter(|note| note.broker_app_id != broker_app_id)
            .count())
    }
}

pub struct Stores {
    pub placements: Arc<PostgresPlacementRepo>,
    pub notes: Arc<PostgresCreateNotes>,
    pub spent: Arc<PostgresSpentEnvelopes>,
}

impl Stores {
    pub fn over(pool: PgPool) -> Arc<Self> {
        Arc::new(Self {
            placements: PostgresPlacementRepo::new(pool.clone()),
            notes: PostgresCreateNotes::new(pool.clone()),
            spent: PostgresSpentEnvelopes::new(pool),
        })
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
    async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
        anyhow::ensure!(
            !placement.sandbox_id.is_empty(),
            "placement without a sandbox"
        );
        let urls = serde_json::to_value(&placement.preview_urls)?;
        let n = sqlx::query(
            "INSERT INTO sandbox_placements(sandbox_id,broker_app_id,seal_id,payer,provider_app_id,preview_urls,hourly_micros,stopped_hourly_micros) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (sandbox_id) DO NOTHING",
        )
        .bind(&placement.sandbox_id)
        .bind(&placement.broker_app_id)
        .bind(placement.seal_id.as_slice())
        .bind(format!("{:#x}", placement.payer))
        .bind(&placement.provider_app_id)
        .bind(&urls)
        .bind(placement.hourly_micros)
        .bind(placement.stopped_hourly_micros)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            let stored = self.get(&placement.sandbox_id).await?;
            anyhow::ensure!(
                stored.as_ref() == Some(placement),
                "a sandbox cannot change its placement"
            );
        }
        Ok(())
    }

    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
        Ok(sqlx::query_as::<_, PlacementRow>(
            "SELECT sandbox_id,broker_app_id,seal_id,payer,provider_app_id,preview_urls,hourly_micros,stopped_hourly_micros \
             FROM sandbox_placements WHERE sandbox_id=$1",
        )
        .bind(sandbox_id)
        .fetch_optional(&self.pool)
        .await?
        .map(TryInto::try_into)
        .transpose()?)
    }

    async fn get_many(
        &self,
        sandbox_ids: &[String],
    ) -> anyhow::Result<std::collections::HashMap<String, Placement>> {
        let rows = sqlx::query_as::<_, PlacementRow>(
            "SELECT sandbox_id,broker_app_id,seal_id,payer,provider_app_id,preview_urls,hourly_micros,stopped_hourly_micros \
             FROM sandbox_placements WHERE sandbox_id = ANY($1)",
        )
        .bind(sandbox_ids)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| Ok((row.sandbox_id.clone(), row.try_into()?)))
            .collect()
    }
}

#[async_trait]
impl PlacementsQuery for PostgresPlacementRepo {
    async fn payers_of_broker(&self, broker_app_id: &str) -> anyhow::Result<Vec<Address>> {
        let payers: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT payer FROM sandbox_placements WHERE broker_app_id=$1 ORDER BY payer",
        )
        .bind(broker_app_id)
        .fetch_all(&self.pool)
        .await?;
        payers
            .into_iter()
            .map(|p| p.parse().map_err(anyhow::Error::from))
            .collect()
    }

    async fn at_other_brokers(&self, broker_app_id: &str) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT sandbox_id FROM sandbox_placements WHERE broker_app_id <> $1 ORDER BY sandbox_id",
        )
        .bind(broker_app_id)
        .fetch_all(&self.pool)
        .await?)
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
    async fn spend(&self, wallet: Address, nonce: &str, expires_at: i64) -> anyhow::Result<bool> {
        let n = sqlx::query(
            "WITH pruned AS ( \
               DELETE FROM spent_envelopes \
                WHERE expires_at < extract(epoch from now())::bigint - $4 \
             ) \
             INSERT INTO spent_envelopes(wallet,nonce,expires_at) VALUES($1,$2,$3) \
             ON CONFLICT (wallet,nonce) DO NOTHING RETURNING wallet",
        )
        .bind(format!("{wallet:#x}"))
        .bind(nonce)
        .bind(expires_at)
        .bind(SPENT_ENVELOPE_GRACE_SECS)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    async fn is_spent(&self, wallet: Address, nonce: &str) -> anyhow::Result<bool> {
        let spent: Option<String> = sqlx::query_scalar(
            "WITH pruned AS ( \
               DELETE FROM spent_envelopes \
                WHERE expires_at < extract(epoch from now())::bigint - $3 \
             ) \
             SELECT wallet FROM spent_envelopes WHERE wallet=$1 AND nonce=$2",
        )
        .bind(format!("{wallet:#x}"))
        .bind(nonce)
        .bind(SPENT_ENVELOPE_GRACE_SECS)
        .fetch_optional(&self.pool)
        .await?;
        Ok(spent.is_some())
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
        broker_app_id: &str,
        seal_id: SealId,
        payer: Address,
    ) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar(
            "INSERT INTO placed_creates(broker_app_id,seal_id,payer) VALUES($1,$2,$3) RETURNING id",
        )
        .bind(broker_app_id)
        .bind(seal_id.as_slice())
        .bind(format!("{payer:#x}"))
        .fetch_one(&self.pool)
        .await?)
    }

    async fn settle(&self, ids: &[i64]) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM placed_creates WHERE id = ANY($1)")
            .bind(ids)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn notes_of(&self, payer: Address) -> anyhow::Result<Vec<CreateNote>> {
        let rows = sqlx::query_as::<_, NoteRow>(
            "SELECT id,broker_app_id,seal_id,payer, \
                    floor(extract(epoch from sent_at))::bigint AS sent_at, \
                    floor(extract(epoch from now() - sent_at))::bigint AS age_secs \
             FROM placed_creates WHERE payer=$1 ORDER BY sent_at,id",
        )
        .bind(format!("{payer:#x}"))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn payers_with_old_notes(
        &self,
        broker_app_id: &str,
        older_than_secs: i64,
    ) -> anyhow::Result<Vec<Address>> {
        let payers: Vec<String> = sqlx::query_scalar(
            "SELECT payer FROM placed_creates \
             WHERE broker_app_id=$1 AND sent_at <= now() - make_interval(secs => $2::double precision) \
             GROUP BY payer ORDER BY min(sent_at),payer",
        )
        .bind(broker_app_id)
        .bind(older_than_secs)
        .fetch_all(&self.pool)
        .await?;
        payers
            .into_iter()
            .map(|p| p.parse().map_err(anyhow::Error::from))
            .collect()
    }

    async fn count_at_other_brokers(&self, broker_app_id: &str) -> anyhow::Result<usize> {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM placed_creates WHERE broker_app_id <> $1")
                .bind(broker_app_id)
                .fetch_one(&self.pool)
                .await?;
        Ok(n as usize)
    }
}

/// The twin of [`PostgresPlacementRepo`]: one row store (the crate's
/// existing in-memory one) mirrored into what `PlacementsQuery` asks of its
/// table, whose columns it cannot read off the trait.
pub struct PlacementsMirror {
    rows: crate::broker::InMemoryPlacementRepo,
    seen: Mutex<std::collections::HashMap<String, (String, Address)>>,
}

impl PlacementsMirror {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            rows: crate::broker::InMemoryPlacementRepo::default(),
            seen: Mutex::new(std::collections::HashMap::new()),
        })
    }
}

#[async_trait]
impl PlacementRepo for PlacementsMirror {
    async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
        self.rows.record(placement).await?;
        self.seen.lock().unwrap().insert(
            placement.sandbox_id.clone(),
            (placement.broker_app_id.clone(), placement.payer),
        );
        Ok(())
    }

    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
        self.rows.get(sandbox_id).await
    }

    async fn get_many(
        &self,
        sandbox_ids: &[String],
    ) -> anyhow::Result<std::collections::HashMap<String, Placement>> {
        self.rows.get_many(sandbox_ids).await
    }
}

#[async_trait]
impl PlacementsQuery for PlacementsMirror {
    async fn payers_of_broker(&self, broker_app_id: &str) -> anyhow::Result<Vec<Address>> {
        let mut payers: Vec<Address> = self
            .seen
            .lock()
            .unwrap()
            .values()
            .filter(|(broker, _)| broker == broker_app_id)
            .map(|(_, payer)| *payer)
            .collect();
        payers.sort();
        payers.dedup();
        Ok(payers)
    }

    async fn at_other_brokers(&self, broker_app_id: &str) -> anyhow::Result<Vec<String>> {
        let mut ids: Vec<String> = self
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, (broker, _))| broker != broker_app_id)
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::PlacementRepo;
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
            hourly_micros: None,
            stopped_hourly_micros: None,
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
        assert!((0..60).contains(&rows[0].age_secs), "{rows:?}");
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
            notes.payers_with_old_notes(BROKER, 600).await.unwrap(),
            Vec::<Address>::new(),
            "nothing is old yet"
        );
        at.store(700, Ordering::SeqCst);
        let _ = notes
            .note(BROKER, SealId::repeat_byte(5), payer(0x44))
            .await
            .unwrap();
        assert_eq!(
            notes.payers_with_old_notes(BROKER, 600).await.unwrap(),
            vec![payer(0x11), payer(0x22), payer(0x33)],
            "0x44's note is the only young one"
        );
        at.store(701, Ordering::SeqCst);
        let _ = notes
            .note(BROKER, SealId::repeat_byte(6), payer(0x11))
            .await
            .unwrap();
        assert_eq!(
            notes.payers_with_old_notes(BROKER, 600).await.unwrap(),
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
        let rows = PlacementsMirror::new();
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
        assert_eq!(rows.at_other_brokers(BROKER).await.unwrap(), ["sb-3"]);
        assert_eq!(rows.at_other_brokers("").await.unwrap().len(), 4);
    }
}
