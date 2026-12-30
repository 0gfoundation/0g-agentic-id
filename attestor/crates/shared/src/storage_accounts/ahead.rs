use crate::account_service::{AccountError, AccountService};
use crate::agent_storage::{FileAhead, FileToRead, StorageAccess};
use crate::types::SealId;
use alloy::primitives::B256;
use futures::future::{BoxFuture, FutureExt, Shared};
use futures::stream::{BoxStream, FuturesUnordered, StreamExt};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

const TRIES: usize = 2;

#[derive(Clone, Debug)]
pub(crate) struct AheadLimits {
    pub bytes: u64,
    pub an_agents_reads: usize,
    pub at_once: usize,
    pub keep: Duration,
    pub again_after: Duration,
}

impl Default for AheadLimits {
    fn default() -> Self {
        Self {
            bytes: 128 << 20,
            an_agents_reads: 32,
            at_once: 128,
            keep: Duration::from_secs(180),
            again_after: Duration::from_millis(200),
        }
    }
}

type Reading = Shared<BoxFuture<'static, Option<FileAhead>>>;

struct Batch {
    number: u64,
    bytes: u64,
    readings: Vec<(B256, Reading)>,
}

#[derive(Default)]
struct Held {
    agents: HashMap<SealId, Batch>,
    bytes: u64,
    begun: u64,
}

impl Held {
    fn drop_batch(&mut self, agent: SealId) -> Option<Batch> {
        let batch = self.agents.remove(&agent)?;
        self.bytes -= batch.bytes;
        Some(batch)
    }
}

pub(crate) struct Ahead {
    limits: AheadLimits,
    at_once: Arc<Semaphore>,
    held: Mutex<Held>,
}

impl Ahead {
    pub(crate) fn new(limits: AheadLimits) -> Arc<Self> {
        Arc::new(Self {
            at_once: Arc::new(Semaphore::new(limits.at_once)),
            held: Mutex::default(),
            limits,
        })
    }

    pub(crate) fn begin(
        self: &Arc<Self>,
        agent: SealId,
        access: &StorageAccess,
        service: Arc<dyn AccountService>,
    ) -> bool {
        let number = {
            let mut held = self.held.lock().unwrap();
            let mut former: HashMap<B256, Reading> = held
                .drop_batch(agent)
                .map(|batch| batch.readings.into_iter().collect())
                .unwrap_or_default();
            let bytes = access.files.iter().map(|file| file.size).sum::<u64>();
            if access.files.is_empty() || held.bytes + bytes > self.limits.bytes {
                return false;
            }
            let reader = Arc::new(Reader {
                service,
                keys: keys_of(access),
                reads: Semaphore::new(self.limits.an_agents_reads),
                at_once: self.at_once.clone(),
                again_after: self.limits.again_after,
            });
            let readings = access
                .files
                .iter()
                .map(|file| {
                    let reading = match former.remove(&file.hash) {
                        Some(reading) if reading.clone().now_or_never() != Some(None) => reading,
                        _ => reader.clone().begin(file.clone()),
                    };
                    (file.hash, reading)
                })
                .collect();
            held.begun += 1;
            held.bytes += bytes;
            let number = held.begun;
            held.agents.insert(
                agent,
                Batch {
                    number,
                    bytes,
                    readings,
                },
            );
            number
        };
        let (kept, keep) = (Arc::downgrade(self), self.limits.keep);
        tokio::spawn(async move {
            tokio::time::sleep(keep).await;
            if let Some(kept) = kept.upgrade() {
                kept.forget(agent, number);
            }
        });
        true
    }

    pub(crate) fn take(self: &Arc<Self>, agent: SealId) -> Option<BoxStream<'static, FileAhead>> {
        let (number, readings) = {
            let held = self.held.lock().unwrap();
            let batch = held.agents.get(&agent)?;
            let readings: FuturesUnordered<Reading> = batch
                .readings
                .iter()
                .map(|(_, reading)| reading.clone())
                .collect();
            (batch.number, readings)
        };
        let kept = self.clone();
        let end = futures::stream::once(async move {
            kept.forget(agent, number);
            None
        });
        Some(
            readings
                .chain(end)
                .filter_map(|file| async move { file })
                .boxed(),
        )
    }

    fn forget(&self, agent: SealId, number: u64) {
        let mut held = self.held.lock().unwrap();
        if held.agents.get(&agent).is_some_and(|b| b.number == number) {
            held.drop_batch(agent);
        }
    }

    #[cfg(test)]
    pub(crate) fn holds(&self) -> (usize, u64) {
        let held = self.held.lock().unwrap();
        (held.agents.len(), held.bytes)
    }
}

fn keys_of(access: &StorageAccess) -> Vec<(String, [u8; 32])> {
    let own = access.write.iter().map(|own| (own.account.clone(), own.key.0));
    let guests = access.read.iter().map(|key| (key.account.clone(), key.key.0));
    own.chain(guests).collect()
}

struct Reader {
    service: Arc<dyn AccountService>,
    keys: Vec<(String, [u8; 32])>,
    reads: Semaphore,
    at_once: Arc<Semaphore>,
    again_after: Duration,
}

impl Reader {
    fn begin(self: Arc<Self>, file: FileToRead) -> Reading {
        let task = tokio::spawn(async move { self.read(&file).await });
        async move { task.await.ok().flatten() }.boxed().shared()
    }

    async fn read(&self, file: &FileToRead) -> Option<FileAhead> {
        let _of_an_agent = self.reads.acquire().await.ok()?;
        let _at_once = self.at_once.acquire().await.ok()?;
        for left in (0..TRIES).rev() {
            match self.read_once(file).await {
                Ok(found) => return found,
                Err(AccountError::Unavailable { .. }) if left > 0 => {
                    tokio::time::sleep(self.again_after).await;
                }
                Err(error) => {
                    tracing::info!(hash = %file.hash, %error, "storage: a file could not be read ahead; its agent reads it itself");
                    return None;
                }
            }
        }
        None
    }

    async fn read_once(&self, file: &FileToRead) -> Result<Option<FileAhead>, AccountError> {
        let (its, others): (Vec<_>, Vec<_>) = self
            .keys
            .iter()
            .partition(|(account, _)| *account == file.account);
        for (account, key) in its.into_iter().chain(others) {
            if let Some(found) = self.service.read_file(key, file.hash, file.size).await? {
                return Ok(Some(FileAhead {
                    account: account.clone(),
                    hash: file.hash,
                    file: found,
                }));
            }
        }
        Ok(None)
    }
}
