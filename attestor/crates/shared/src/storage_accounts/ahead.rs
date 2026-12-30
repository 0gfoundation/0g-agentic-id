use crate::account_service::{AccountError, AccountService};
use crate::agent_storage::{FileAhead, FileToRead, StorageAccess};
use crate::types::SealId;
use alloy::primitives::B256;
use futures::future::{BoxFuture, FutureExt, Shared};
use futures::stream::{BoxStream, FuturesUnordered, StreamExt};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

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
    readings: Readings,
    taken: bool,
}

enum Readings {
    Begun(Vec<(B256, Reading)>),
    WhenAsked(Arc<Reader>, Vec<FileToRead>),
}

#[derive(Default)]
struct Held {
    agents: HashMap<SealId, Batch>,
    somebody_took: bool,
    left: HashSet<SealId>,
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
        self.is_likely_to_take(agent) && self.keep(agent, access, service, true)
    }

    pub(crate) fn offer(
        self: &Arc<Self>,
        agent: SealId,
        access: &StorageAccess,
        service: Arc<dyn AccountService>,
    ) -> bool {
        self.keep(agent, access, service, self.is_likely_to_take(agent))
    }

    fn is_likely_to_take(&self, agent: SealId) -> bool {
        let held = self.held.lock().unwrap();
        held.somebody_took && !held.left.contains(&agent)
    }

    fn keep(
        self: &Arc<Self>,
        agent: SealId,
        access: &StorageAccess,
        service: Arc<dyn AccountService>,
        at_once: bool,
    ) -> bool {
        let number = {
            let mut held = self.held.lock().unwrap();
            let mut former: HashMap<B256, Reading> = match held.drop_batch(agent) {
                Some(Batch {
                    readings: Readings::Begun(readings),
                    ..
                }) => readings.into_iter().collect(),
                _ => HashMap::new(),
            };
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
            let readings = if at_once || !former.is_empty() {
                Readings::Begun(reader.begin_all(&access.files, &mut former))
            } else {
                Readings::WhenAsked(reader, access.files.clone())
            };
            held.begun += 1;
            held.bytes += bytes;
            let number = held.begun;
            held.agents.insert(
                agent,
                Batch {
                    number,
                    bytes,
                    readings,
                    taken: false,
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
            let mut held = self.held.lock().unwrap();
            let batch = held.agents.get_mut(&agent)?;
            batch.taken = true;
            if let Readings::WhenAsked(reader, files) = &batch.readings {
                batch.readings = Readings::Begun(reader.begin_all(files, &mut HashMap::new()));
            }
            let Readings::Begun(begun) = &batch.readings else {
                return None;
            };
            let readings: FuturesUnordered<Reading> =
                begun.iter().map(|(_, reading)| reading.clone()).collect();
            let number = batch.number;
            held.somebody_took = true;
            held.left.remove(&agent);
            (number, readings)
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
            if held.drop_batch(agent).is_some_and(|batch| !batch.taken) {
                held.left.insert(agent);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn took_before(&self, agent: SealId) {
        let mut held = self.held.lock().unwrap();
        held.somebody_took = true;
        held.left.remove(&agent);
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

struct Begun(JoinHandle<Option<FileAhead>>);

impl Drop for Begun {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Reader {
    fn begin_all(
        self: &Arc<Self>,
        files: &[FileToRead],
        former: &mut HashMap<B256, Reading>,
    ) -> Vec<(B256, Reading)> {
        files
            .iter()
            .map(|file| {
                let reading = match former.remove(&file.hash) {
                    Some(reading) if reading.clone().now_or_never() != Some(None) => reading,
                    _ => self.clone().begin(file.clone()),
                };
                (file.hash, reading)
            })
            .collect()
    }

    fn begin(self: Arc<Self>, file: FileToRead) -> Reading {
        let mut begun = Begun(tokio::spawn(async move { self.read(&file).await }));
        async move { (&mut begun.0).await.ok().flatten() }
            .boxed()
            .shared()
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
