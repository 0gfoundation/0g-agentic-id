use crate::jobs::Ctx;
use attestor_shared::clock;
use attestor_shared::first_data::{DueFile, SentEntry};
use attestor_shared::wallet::NoRoom;
use attestor_shared::TransactionOutcome;
use chrono::Duration as ChronoDuration;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

const AT_ONCE: usize = 4;
const LOOK: Duration = Duration::from_secs(1);
const HELD_FOR_SECS: i64 = 120;
const UNCLEAR_FOR_SECS: i64 = 120;
const NODES_LEARN_WITHIN: Duration = Duration::from_secs(60);
const SERVED_WITHIN: Duration = Duration::from_secs(120);
const FIRST_PAUSE_SECS: i64 = 5;
const LONGEST_PAUSE_SECS: i64 = 10 * 60;
const TOO_LONG_SECS: i64 = 60 * 60;
const TIDY_EVERY: Duration = Duration::from_secs(10 * 60);

pub async fn run(ctx: Ctx) {
    let free = Arc::new(Semaphore::new(AT_ONCE));
    let mut tidied = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(LOOK).await;
        if tidied.elapsed() >= TIDY_EVERY {
            tidied = tokio::time::Instant::now();
            match ctx.first_data.forget().await {
                Ok(0) => {}
                Ok(files) => tracing::info!(files, "first data that the storage has is no longer kept"),
                Err(error) => tracing::warn!(%error, "first data that is no longer needed stays"),
            }
        }
        let room = free.available_permits();
        if room == 0 {
            continue;
        }
        let due = match ctx.first_data.claim(HELD_FOR_SECS, room).await {
            Ok(due) => due,
            Err(error) => {
                tracing::warn!(%error, "the first data that waits for the storage could not be read");
                continue;
            }
        };
        for file in due {
            let permit = free.clone().acquire_owned().await.expect("never closed");
            let ctx = ctx.clone();
            tokio::spawn(async move {
                store(&ctx, file).await;
                drop(permit);
            });
        }
    }
}

pub(crate) async fn store(ctx: &Ctx, file: DueFile) {
    let holds = async {
        loop {
            tokio::time::sleep(Duration::from_secs(HELD_FOR_SECS as u64 / 3)).await;
            if let Err(error) = ctx.first_data.hold(file.root, HELD_FOR_SECS).await {
                tracing::warn!(root = ?file.root, %error, "the hold on first data could not be renewed");
            }
        }
    };
    let done = tokio::select! {
        done = upload(ctx, &file) => done,
        _ = holds => unreachable!(),
    };
    let kept_for = (clock::now() - file.kept_since).num_seconds();
    let noted = match done {
        Ok(()) => {
            tracing::info!(seal_id = ?file.seal_id, root = ?file.root, bytes = file.content.len(), kept_for, "first data is in the storage");
            ctx.first_data.stored(file.root).await
        }
        Err(error) => {
            let (pause, why) = match error.downcast_ref::<NoRoom>() {
                Some(_) => (FIRST_PAUSE_SECS, format!("{error:#}")),
                None => (pause_after(file.tries), format!("{error:#}")),
            };
            if kept_for >= TOO_LONG_SECS {
                tracing::error!(seal_id = ?file.seal_id, root = ?file.root, kept_for, tries = file.tries, %why, "first data is still not in the storage; only the attestor has it");
            } else {
                tracing::warn!(seal_id = ?file.seal_id, root = ?file.root, tries = file.tries, pause, %why, "first data did not get into the storage; it is tried again");
            }
            ctx.first_data.again(file.root, pause, &why).await
        }
    };
    if let Err(error) = noted {
        tracing::warn!(root = ?file.root, %error, "what became of first data could not be noted");
    }
}

fn pause_after(tries: u32) -> i64 {
    (FIRST_PAUSE_SECS * 3i64.pow(tries.min(6))).min(LONGEST_PAUSE_SECS)
}

async fn upload(ctx: &Ctx, file: &DueFile) -> anyhow::Result<()> {
    if ctx.storage.holds(file.root).await? {
        return Ok(());
    }
    if !ctx.storage.knows(file.root).await? {
        register(ctx, file).await?;
        until(NODES_LEARN_WITHIN, "the storage nodes have not seen its registration", || {
            ctx.storage.knows(file.root)
        })
        .await?;
    }
    ctx.storage.put(file.content.to_vec()).await?;
    until(SERVED_WITHIN, "the storage does not serve it yet", || ctx.storage.holds(file.root)).await
}

async fn register(ctx: &Ctx, file: &DueFile) -> anyhow::Result<()> {
    match &file.sent {
        Some(SentEntry { tx_hash: Some(tx), .. }) => match ctx.chain.transaction_outcome(*tx).await? {
            TransactionOutcome::Mined(receipt) if receipt.success => return Ok(()),
            TransactionOutcome::Pending => anyhow::bail!("its registration {tx} is not mined yet"),
            TransactionOutcome::Mined(_) | TransactionOutcome::Unknown => {
                tracing::warn!(root = ?file.root, %tx, "the registration of first data came to nothing; it is sent again");
            }
        },
        Some(SentEntry { at, tx_hash: None }) => {
            anyhow::ensure!(
                clock::now() - *at >= ChronoDuration::seconds(UNCLEAR_FOR_SECS),
                "its registration may be on its way; nobody knows yet"
            );
        }
        None => {}
    }
    let call = ctx.storage.entry_for(&file.content).await?;
    let sent = |tx_hash| Some(SentEntry { at: clock::now(), tx_hash });
    ctx.first_data.sending(file.root, sent(None)).await?;
    let tx = match ctx.chain.register_entry(call).await {
        Ok(tx) => tx,
        Err(error) => {
            if error.downcast_ref::<NoRoom>().is_some() {
                ctx.first_data.sending(file.root, None).await?;
            }
            return Err(error);
        }
    };
    ctx.first_data.sending(file.root, sent(Some(tx))).await?;
    let receipt = ctx.chain.wait_receipt(tx).await?;
    anyhow::ensure!(receipt.success, "its registration {tx} was reverted");
    Ok(())
}

async fn until<F, Fut>(limit: Duration, late: &'static str, mut is_so: F) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<bool>>,
{
    let end = tokio::time::Instant::now() + limit;
    let mut last = None;
    loop {
        match is_so().await {
            Ok(true) => return Ok(()),
            Ok(false) => last = None,
            Err(error) => last = Some(error),
        }
        if tokio::time::Instant::now() >= end {
            return Err(match last {
                Some(error) => error.context(late),
                None => anyhow::anyhow!(late),
            });
        }
        tokio::time::sleep(LOOK).await;
    }
}

#[cfg(test)]
#[path = "uploads_tests.rs"]
mod tests;
