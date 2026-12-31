use super::ahead::{Ahead, AheadLimits};
use super::rows::MemoryStorageStore;
use super::tests::{an_agent_in_order, world, LI};
use crate::account_service::mocks::{address_of, AccountCall, MockAccountService};
use crate::account_service::{AccountError, AccountService, KeyRole, NewKey};
use crate::agent_storage::mocks::MockAgentFiles;
use crate::agent_storage::{
    AgentFile, AgentStorage as _, FileAhead, FileToRead, OwnStorage, ReadKey, StorageAccess,
};
use crate::types::SealId;
use alloy::primitives::B256;
use futures::StreamExt;
use std::sync::Arc;
use std::time::Duration;

const AGENT: SealId = SealId::repeat_byte(0x41);
const OTHER: SealId = SealId::repeat_byte(0x42);
const OWN_KEY: [u8; 32] = [7; 32];
const GUEST_KEY: [u8; 32] = [8; 32];

struct World {
    service: Arc<MockAccountService>,
    own: String,
    source: String,
    access: StorageAccess,
}

fn hash(n: u8) -> B256 {
    B256::with_last_byte(n)
}

fn content(n: u8) -> Vec<u8> {
    vec![n; 10]
}

async fn a_world() -> World {
    let service = MockAccountService::new();
    let mut accounts = Vec::new();
    for (agent, key, role) in [
        (AGENT, OWN_KEY, KeyRole::Own),
        (
            OTHER,
            GUEST_KEY,
            KeyRole::Guest {
                expires_at: i64::MAX,
                month_micros: 1,
            },
        ),
    ] {
        let account = service.open(agent).await.unwrap();
        let card = service.offer(&account, "wang", 1_000_000);
        service.take_card(&account, &card).await.unwrap();
        service
            .add_key(&NewKey {
                account_id: account.clone(),
                holder: AGENT,
                role,
                private_key: key,
            })
            .await
            .unwrap();
        accounts.push(account);
    }
    let (own, source) = (accounts[0].clone(), accounts[1].clone());
    let access = StorageAccess {
        version: 1,
        relayer: "https://storage.test".into(),
        chain_id: 16602,
        payouts: "0x".into(),
        write: Some(OwnStorage {
            account: own.clone(),
            key: B256::from(OWN_KEY),
            max_bytes: 0,
            held_bytes: 0,
        }),
        read: vec![ReadKey {
            account: source.clone(),
            key: B256::from(GUEST_KEY),
        }],
        files: vec![],
    };
    World {
        service,
        own,
        source,
        access,
    }
}

impl World {
    fn names(&self, account: &str, files: &[u8]) -> StorageAccess {
        let files = files.iter().map(|n| FileToRead {
            account: account.into(),
            hash: hash(*n),
            size: 10,
        });
        StorageAccess {
            files: files.collect(),
            ..self.access.clone()
        }
    }

    fn keep(&self, account: &str, files: &[u8]) {
        for n in files {
            self.service.stores_bytes(account, hash(*n), &content(*n));
        }
    }

    fn begin(&self, ahead: &Arc<Ahead>, agent: SealId, access: &StorageAccess) -> bool {
        ahead.took_before(agent);
        ahead.begin(agent, access, self.service.clone())
    }

    fn asked(&self) -> Vec<([u8; 32], u8)> {
        let calls = self.service.calls();
        let reads = calls.iter().filter_map(|call| match call {
            AccountCall::ReadFile(address, hash) => {
                let key = [OWN_KEY, GUEST_KEY]
                    .into_iter()
                    .find(|key| address_of(key) == *address);
                Some((key.expect("a key of this world"), hash.0[31]))
            }
            _ => None,
        });
        reads.collect()
    }
}

async fn handed_over(ahead: &Arc<Ahead>, agent: SealId) -> Option<Vec<FileAhead>> {
    Some(ahead.take(agent)?.collect().await)
}

fn names_of(files: &[FileAhead]) -> Vec<u8> {
    files.iter().map(|file| file.hash.0[31]).collect()
}

fn sorted(mut names: Vec<u8>) -> Vec<u8> {
    names.sort();
    names
}

#[tokio::test]
async fn a_start_finds_the_agents_files_read() {
    let (store, service) = (MemoryStorageStore::new(), MockAccountService::new());
    let files = MockAgentFiles::new();
    let account = an_agent_in_order(store.clone(), service.clone(), files.clone(), AGENT, LI).await;
    let listed = [1, 2].map(|n| AgentFile {
        account: account.clone(),
        hash: hash(n),
        size: 10,
    });
    files.files.lock().unwrap().insert(AGENT, listed.to_vec());
    for n in [1, 2] {
        service.stores_bytes(&account, hash(n), &content(n));
    }
    let storage = world(store, service, files);
    let access = storage.for_boot(AGENT, LI).await.unwrap().unwrap();
    assert!(storage.files_ahead(AGENT).is_none(), "nobody asked yet");
    assert!(!storage.read_ahead(AGENT, &access), "no container took any yet");
    assert!(storage.offer_files(AGENT, &access));
    let got: Vec<FileAhead> = storage.files_ahead(AGENT).unwrap().collect().await;
    assert_eq!(sorted(names_of(&got)), [1, 2]);
    for file in got {
        assert_eq!(file.account, account);
        assert_eq!(file.file.bytes, content(file.hash.0[31]));
        assert_eq!(file.file.chunk_size, 1 << 20);
    }
    assert!(storage.files_ahead(AGENT).is_none(), "they are handed over once");
    assert!(storage.files_ahead(OTHER).is_none());
    assert!(storage.read_ahead(AGENT, &access), "the next start's are read at once");
    assert!(storage.read_ahead(OTHER, &access), "and those of any other agent");
}

#[tokio::test(start_paused = true)]
async fn one_container_that_asks_speaks_for_every_agent_whose_own_did_not_stay_away() {
    let w = a_world().await;
    w.keep(&w.own, &[1]);
    let ahead = Ahead::new(AheadLimits::default());
    let list = w.names(&w.own, &[1]);
    let service = || w.service.clone();
    let third = SealId::repeat_byte(0x77);

    assert!(ahead.offer(OTHER, &list, service()));
    tokio::time::sleep(AheadLimits::default().keep + Duration::from_secs(1)).await;
    assert!(!ahead.begin(third, &list, service()), "nobody has asked for any yet");

    assert!(ahead.offer(AGENT, &list, service()));
    assert_eq!(handed_over(&ahead, AGENT).await.unwrap().len(), 1);
    assert!(ahead.begin(third, &list, service()));
    assert!(!ahead.begin(OTHER, &list, service()), "its own container left them");

    assert!(ahead.offer(OTHER, &list, service()));
    assert_eq!(handed_over(&ahead, OTHER).await.unwrap().len(), 1);
    assert!(ahead.begin(OTHER, &list, service()));
}

#[tokio::test(start_paused = true)]
async fn nothing_is_read_for_a_container_that_does_not_ask() {
    let w = a_world().await;
    w.keep(&w.own, &[1, 2]);
    let ahead = Ahead::new(AheadLimits::default());
    let list = w.names(&w.own, &[1, 2]);
    let long = AheadLimits::default().keep + Duration::from_secs(1);
    let service = || w.service.clone();

    assert!(!ahead.begin(AGENT, &list, service()));
    assert!(ahead.offer(AGENT, &list, service()));
    tokio::time::sleep(long).await;
    assert!(ahead.take(AGENT).is_none());
    assert_eq!(w.asked(), [], "an older container reads them itself");

    assert!(ahead.offer(AGENT, &list, service()));
    assert_eq!(handed_over(&ahead, AGENT).await.unwrap().len(), 2);
    assert_eq!(w.asked().len(), 2);

    assert!(ahead.begin(AGENT, &list, service()));
    tokio::time::sleep(long).await;
    assert_eq!(w.asked().len(), 4, "read at once, and nobody came");
    assert!(!ahead.begin(AGENT, &list, service()));
    assert!(!ahead.begin(AGENT, &list, service()));
    tokio::time::sleep(long).await;
    assert_eq!(w.asked().len(), 4, "not again in vain");
}

#[tokio::test(start_paused = true)]
async fn a_reading_nobody_waits_for_is_called_off() {
    let w = a_world().await;
    w.keep(&w.own, &[1, 2, 3]);
    let ahead = Ahead::new(AheadLimits {
        at_once: 2,
        ..AheadLimits::default()
    });
    w.service.slow_down("read_file", Duration::from_secs(3_600));
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1, 2])));
    tokio::time::sleep(AheadLimits::default().keep + Duration::from_secs(1)).await;
    w.service.slow_down("read_file", Duration::ZERO);
    assert!(w.begin(&ahead, OTHER, &w.names(&w.own, &[3])));
    let got = tokio::time::timeout(Duration::from_secs(1), handed_over(&ahead, OTHER)).await;
    assert_eq!(names_of(&got.expect("both places are free again").unwrap()), [3]);
}

#[tokio::test]
async fn an_agent_without_files_waits_for_nothing() {
    let w = a_world().await;
    let ahead = Ahead::new(AheadLimits::default());
    assert!(!w.begin(&ahead, AGENT, &w.access));
    assert!(ahead.take(AGENT).is_none());
}

#[tokio::test]
async fn a_file_is_asked_for_with_the_key_of_the_account_it_lies_in() {
    let w = a_world().await;
    w.keep(&w.source, &[1, 2]);
    let ahead = Ahead::new(AheadLimits::default());
    assert!(w.begin(&ahead, AGENT, &w.names(&w.source, &[1])));
    let got = handed_over(&ahead, AGENT).await.unwrap();
    assert_eq!((names_of(&got), &got[0].account), (vec![1], &w.source));
    assert_eq!(w.asked(), [(GUEST_KEY, 1)]);

    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[2])));
    let got = handed_over(&ahead, AGENT).await.unwrap();
    assert_eq!((names_of(&got), &got[0].account), (vec![2], &w.source));
    assert_eq!(w.asked()[1..], [(OWN_KEY, 2), (GUEST_KEY, 2)]);
}

#[tokio::test(start_paused = true)]
async fn what_cannot_be_read_is_left_out() {
    let w = a_world().await;
    w.keep(&w.own, &[1]);
    let ahead = Ahead::new(AheadLimits::default());
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1, 2])));
    let got = handed_over(&ahead, AGENT).await.unwrap();
    assert_eq!(names_of(&got), [1]);

    let away = AccountError::Unavailable {
        op: "read_file",
        why: "no answer in time".into(),
    };
    let nobody_pays = AccountError::Refused {
        op: "read_file",
        code: "no_funds".into(),
    };
    for (error, tries) in [(away, 2), (nobody_pays, 1)] {
        w.service.refuse("read_file", error);
        let before = w.asked().len();
        assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1])));
        assert_eq!(handed_over(&ahead, AGENT).await, Some(vec![]));
        assert_eq!(w.asked().len() - before, tries);
    }
}

#[tokio::test(start_paused = true)]
async fn a_second_list_reads_only_what_is_new() {
    let w = a_world().await;
    w.keep(&w.own, &[1, 2, 3]);
    let ahead = Ahead::new(AheadLimits::default());
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1, 2, 4])));
    tokio::time::sleep(Duration::from_secs(1)).await;
    w.keep(&w.own, &[4]);
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[2, 3, 4])));
    let got = handed_over(&ahead, AGENT).await.unwrap();
    assert_eq!(sorted(names_of(&got)), [2, 3, 4], "the first is needed no more");
    let mut asked: Vec<u8> = w.asked().into_iter().map(|(_, n)| n).collect();
    asked.sort();
    assert_eq!(asked, [1, 2, 3, 4, 4, 4], "one that was not there is asked for again");
    assert_eq!(ahead.holds(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn each_file_is_handed_over_when_it_is_there() {
    let w = a_world().await;
    w.keep(&w.own, &[1, 2]);
    let ahead = Ahead::new(AheadLimits::default());
    w.service.slow_down("read_file", Duration::from_secs(5));
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1])));
    tokio::time::sleep(Duration::from_secs(1)).await;
    w.service.slow_down("read_file", Duration::ZERO);
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1, 2])));
    let mut files = ahead.take(AGENT).unwrap();
    let began = tokio::time::Instant::now();
    assert_eq!(names_of(&[files.next().await.unwrap()]), [2]);
    assert!(began.elapsed() < Duration::from_secs(1));
    assert_eq!(names_of(&[files.next().await.unwrap()]), [1]);
    assert!(began.elapsed() < Duration::from_secs(5), "it was begun before");
    assert!(files.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn it_keeps_only_so_much_and_only_so_long() {
    let w = a_world().await;
    w.keep(&w.own, &[1, 2, 3]);
    let ahead = Ahead::new(AheadLimits {
        bytes: 25,
        ..AheadLimits::default()
    });
    let keep = AheadLimits::default().keep;
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1, 2])));
    assert!(!w.begin(&ahead, OTHER, &w.names(&w.own, &[3])), "there is no room");
    assert_eq!(ahead.holds(), (1, 20));

    tokio::time::sleep(keep / 2).await;
    assert!(w.begin(&ahead, AGENT, &w.names(&w.own, &[1])), "its own room counts for it");
    assert_eq!(ahead.holds(), (1, 10));
    tokio::time::sleep(keep / 2 + Duration::from_secs(1)).await;
    assert_eq!(ahead.holds(), (1, 10), "the first list's time is not the second's");
    tokio::time::sleep(keep / 2).await;
    assert_eq!(ahead.holds(), (0, 0), "nobody came for it");
    assert!(ahead.take(AGENT).is_none());

    assert!(w.begin(&ahead, OTHER, &w.names(&w.own, &[3])));
    assert_eq!(ahead.holds(), (1, 10));
    assert!(!w.begin(&ahead, OTHER, &w.names(&w.own, &[1, 2, 3])));
    assert_eq!(ahead.holds(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn it_asks_for_only_so_many_files_at_once() {
    let w = a_world().await;
    let names: Vec<u8> = (1..=12).collect();
    w.keep(&w.own, &names);
    w.service.slow_down("read_file", Duration::from_secs(1));
    let limits = |an_agents_reads, at_once| AheadLimits {
        an_agents_reads,
        at_once,
        ..AheadLimits::default()
    };
    for (limits, agents, secs) in [
        (limits(4, 100), &[AGENT][..], 3),
        (limits(4, 100), &[AGENT, OTHER][..], 3),
        (limits(4, 6), &[AGENT, OTHER][..], 4),
    ] {
        let ahead = Ahead::new(limits);
        let began = tokio::time::Instant::now();
        for agent in agents {
            assert!(w.begin(&ahead, *agent, &w.names(&w.own, &names)));
        }
        for agent in agents {
            assert_eq!(handed_over(&ahead, *agent).await.unwrap().len(), 12);
        }
        assert_eq!(began.elapsed().as_secs(), secs, "{agents:?}");
    }
}
