use super::*;
use alloy::primitives::{Bytes, TxHash, B256};
use attestor_shared::first_data::{FirstData, FirstFile, InMemoryFirstData};
use attestor_shared::mocks::{ConfigurableChain, ConfigurableStorage, EntryFate};
use attestor_shared::StorageClient;
use std::sync::atomic::Ordering;

struct World {
    chain: Arc<ConfigurableChain>,
    storage: Arc<ConfigurableStorage>,
    kept: Arc<InMemoryFirstData>,
    ctx: Ctx,
    root: B256,
}

async fn world() -> World {
    let chain = Arc::new(ConfigurableChain::new());
    let storage = Arc::new(ConfigurableStorage::new());
    *chain.entries_known_by.lock().unwrap() = Some(storage.clone());
    let kept = InMemoryFirstData::new();
    let mut ctx = crate::jobs::tests::ctx_for_tests();
    ctx.chain = chain.clone();
    ctx.storage = storage.clone();
    ctx.first_data = kept.clone();
    let content = Bytes::from_static(b"sealed persona");
    let root = storage.compute_root(&content).await.unwrap();
    kept.keep(B256::repeat_byte(7), &[FirstFile { root, content }]).await.unwrap();
    World {
        chain,
        storage,
        kept,
        ctx,
        root,
    }
}

impl World {
    async fn turn(&self) -> bool {
        self.later(1).await;
        let Some(file) = self.kept.claim(HELD_FOR_SECS, 1).await.unwrap().pop() else {
            return false;
        };
        store(&self.ctx, file).await;
        true
    }

    fn sent(&self) -> usize {
        self.chain.entries.lock().unwrap().len()
    }

    async fn later(&self, secs: u64) {
        tokio::time::advance(Duration::from_secs(secs)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_file_is_registered_once_and_stored() {
    let w = world().await;
    assert!(w.turn().await);
    assert_eq!(w.kept.is_stored(w.root), Some(true));
    assert_eq!((w.sent(), w.storage.put_calls.load(Ordering::SeqCst)), (1, 1));
    assert!(!w.turn().await, "nothing is left to do");
    assert!(w.kept.content(w.root).await.unwrap().is_some(), "a reset today still gets it from here");
    w.later(25 * 60 * 60).await;
    assert_eq!(w.kept.forget().await.unwrap(), 1);
    assert_eq!(w.kept.content(w.root).await.unwrap(), None);
}

#[tokio::test(start_paused = true)]
async fn what_the_storage_has_already_costs_nothing() {
    let w = world().await;
    w.storage.held.lock().unwrap().insert(w.root);
    assert!(w.turn().await);
    assert_eq!(w.kept.is_stored(w.root), Some(true));
    assert_eq!((w.sent(), w.storage.put_calls.load(Ordering::SeqCst)), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn an_upload_that_fails_is_tried_again_and_pays_once() {
    let w = world().await;
    w.storage.put_fails.store(true, Ordering::SeqCst);
    let mut turns = 0;
    for _ in 0..4 * 60 * 60 {
        turns += usize::from(w.turn().await);
        w.later(1).await;
    }
    assert_eq!(w.kept.is_stored(w.root), Some(false));
    assert!((10..60).contains(&turns), "{turns} tries in four hours");
    assert_eq!(w.sent(), 1);
    w.storage.put_fails.store(false, Ordering::SeqCst);
    w.later(LONGEST_PAUSE_SECS as u64).await;
    assert!(w.turn().await);
    assert_eq!(w.kept.is_stored(w.root), Some(true));
    assert_eq!(w.sent(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_registration_that_waits_for_its_block_is_not_sent_again() {
    let w = world().await;
    *w.chain.entry_fate.lock().unwrap() = EntryFate::Pending;
    for _ in 0..20 {
        w.turn().await;
        w.later(LONGEST_PAUSE_SECS as u64).await;
    }
    assert_eq!(w.sent(), 1);
    let tx = w.kept.sent(w.root).and_then(|s| s.tx_hash).expect("the transaction is noted");
    w.storage.known.lock().unwrap().insert(w.root);
    w.chain.receipts.lock().unwrap().insert(
        tx,
        attestor_shared::ReceiptSummary {
            tx_hash: tx,
            block_number: 1,
            success: true,
            agent_id: None,
        },
    );
    assert!(w.turn().await);
    assert_eq!((w.kept.is_stored(w.root), w.sent()), (Some(true), 1));
}

#[tokio::test(start_paused = true)]
async fn a_registration_that_was_reverted_or_dropped_is_sent_again() {
    for dropped in [false, true] {
        let w = world().await;
        *w.chain.entry_fate.lock().unwrap() = if dropped { EntryFate::Pending } else { EntryFate::Reverted };
        assert!(w.turn().await);
        assert_eq!((w.kept.is_stored(w.root), w.sent()), (Some(false), 1));
        if dropped {
            let tx: TxHash = w.kept.sent(w.root).and_then(|s| s.tx_hash).unwrap();
            w.chain.dropped.lock().unwrap().insert(tx);
        }
        *w.chain.entry_fate.lock().unwrap() = EntryFate::Mined;
        w.later(LONGEST_PAUSE_SECS as u64).await;
        assert!(w.turn().await);
        assert_eq!((w.kept.is_stored(w.root), w.sent()), (Some(true), 2));
    }
}

#[tokio::test(start_paused = true)]
async fn nobody_pays_twice_while_it_is_unclear_whether_the_first_went_out() {
    let w = world().await;
    *w.chain.entry_fate.lock().unwrap() = EntryFate::Unclear;
    assert!(w.turn().await);
    assert_eq!(w.sent(), 1);
    *w.chain.entry_fate.lock().unwrap() = EntryFate::Mined;
    w.later(FIRST_PAUSE_SECS as u64 + 1).await;
    assert!(w.turn().await);
    assert_eq!(w.sent(), 1, "it may still show up");
    w.storage.known.lock().unwrap().insert(w.root);
    w.later(LONGEST_PAUSE_SECS as u64).await;
    assert!(w.turn().await);
    assert_eq!((w.kept.is_stored(w.root), w.sent()), (Some(true), 1), "it did show up");

    let w = world().await;
    *w.chain.entry_fate.lock().unwrap() = EntryFate::Unclear;
    assert!(w.turn().await);
    *w.chain.entry_fate.lock().unwrap() = EntryFate::Mined;
    w.later(UNCLEAR_FOR_SECS as u64 + 1).await;
    assert!(w.turn().await);
    assert_eq!((w.kept.is_stored(w.root), w.sent()), (Some(true), 2), "it never came");
}

#[tokio::test(start_paused = true)]
async fn a_full_wallet_is_waited_for_without_a_mark_on_the_file() {
    let w = world().await;
    *w.chain.entry_fate.lock().unwrap() = EntryFate::NoRoom;
    assert!(w.turn().await);
    assert_eq!(w.kept.sent(w.root), None);
    assert!(w.kept.last_error(w.root).is_some());
    *w.chain.entry_fate.lock().unwrap() = EntryFate::Mined;
    w.later(FIRST_PAUSE_SECS as u64 + 1).await;
    assert!(w.turn().await);
    assert_eq!((w.kept.is_stored(w.root), w.sent()), (Some(true), 1));
}

#[tokio::test(start_paused = true)]
async fn a_worker_that_dies_leaves_the_file_to_the_next_one() {
    let w = world().await;
    w.later(1).await;
    let taken = w.kept.claim(HELD_FOR_SECS, 1).await.unwrap();
    assert_eq!(taken.len(), 1);
    assert!(!w.turn().await, "another worker has it");
    w.later(HELD_FOR_SECS as u64 + 1).await;
    assert!(w.turn().await);
    assert_eq!(w.kept.is_stored(w.root), Some(true));
}
