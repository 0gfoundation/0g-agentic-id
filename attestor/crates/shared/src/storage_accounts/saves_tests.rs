//! The rules over the real list of an agent's files: what its saves left on
//! the chain. The other tests here are told by a stand-in which files there
//! are.

use super::rows::MemoryStorageStore;
use super::tests::{settings, KEYS};
use super::AccountStorage;
use crate::account_service::mocks::MockAccountService;
use crate::agent_storage::{AgentStorage as _, CardStanding, OwnersOnChain, StorageError};
use crate::commits::{
    AgentCommit, CommitStore as _, FilesOnChain, InMemoryCommitStore, Outcome, Submitted,
};
use crate::kms::MockKmsClient;
use crate::mocks::{deployment_fixture, InMemoryDeploymentRepo, MockChain};
use crate::types::{CloneRetryParams, SealId};
use alloy::primitives::{keccak256, Address, B256, U256};
use serde_json::json;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;

const WANG: Address = Address::repeat_byte(0x0a);
const LI: Address = Address::repeat_byte(0x0b);
const AGENT: SealId = SealId::repeat_byte(0x51);
const CLONE: SealId = SealId::repeat_byte(0x52);
const MB: u64 = 1_000_000;

struct Attestor {
    chain: Arc<MockChain>,
    deployments: Arc<InMemoryDeploymentRepo>,
    commits: Arc<InMemoryCommitStore>,
    service: Arc<MockAccountService>,
    storage: Arc<AccountStorage>,
}

fn attestor() -> Attestor {
    let chain = Arc::new(MockChain::new());
    let deployments = Arc::new(InMemoryDeploymentRepo::new());
    let commits = InMemoryCommitStore::new();
    let service = MockAccountService::new();
    let clock = service.clone();
    let store = MemoryStorageStore::with_now({
        let clock = clock.clone();
        move || clock.now.load(SeqCst)
    });
    let storage = AccountStorage::over(
        Some(settings()),
        16602,
        KEYS.contract,
        store,
        Some(service.clone()),
        Arc::new(MockKmsClient::dev()),
        Arc::new(FilesOnChain {
            commits: commits.clone(),
            chain: chain.clone(),
            deployments: deployments.clone(),
        }),
        Arc::new(OwnersOnChain {
            chain: chain.clone(),
            deployments: deployments.clone(),
        }),
    )
    .with_clock(move || clock.now.load(SeqCst));
    Attestor {
        chain,
        deployments,
        commits,
        service,
        storage,
    }
}

fn hash(name: &str) -> B256 {
    keccak256(name.as_bytes())
}

impl Attestor {
    fn knows(&self, seal: SealId, agent_id: Option<u64>, owner: Address, from: Option<SealId>) {
        let mut agent = deployment_fixture(seal);
        agent.agent_id = agent_id.map(U256::from);
        agent.owner = owner;
        agent.clone_params = from.map(|source_seal_id| CloneRetryParams {
            source_seal_id,
            name: "a clone".into(),
            description: String::new(),
            image: None,
            authorization: Default::default(),
            owner_signer: None,
        });
        self.deployments.seed(agent);
        self.chain.set_owner_of(owner);
    }

    /// The owner gives the agent a card and accepts it.
    async fn has_a_card_of(&self, seal: SealId, owner: Address) -> (String, String) {
        let account = self.storage.open(seal, owner).await.unwrap().account.unwrap();
        let card = self.service.offer(&account, &format!("{owner}"), 1_000_000);
        self.storage.accept(seal, owner, &card, true).await.unwrap();
        (account, card)
    }

    /// What the agent hands in as its newest save, until it is on chain in
    /// `block`. The chain shows it from then on, whichever agent is asked for.
    async fn saves(&self, seal: SealId, names: &[&str], files: &[(&str, &str, u64)], block: u64) {
        let entry = |name: &&str| {
            json!({
                "role": name,
                "storage_ptr": {"root_hash": "0x", "indexer": "r", "size": 1, "storage": "0g-storage-v2"},
            })
            .to_string()
        };
        let payload = json!({
            "v": 1,
            "seal_id": seal,
            "agent_id": "42",
            "base": B256::ZERO,
            "entries": names
                .iter()
                .map(|name| json!({"description": entry(name), "hash": hash(name)}))
                .collect::<Vec<_>>(),
            "sealed_keys": names.iter().map(|_| "0xaa").collect::<Vec<_>>(),
            "files": files
                .iter()
                .map(|(name, account, size)| {
                    json!({"account": account, "hash": hash(name), "size": size})
                })
                .collect::<Vec<_>>(),
        });
        let save = AgentCommit::parse(&payload.to_string()).unwrap();
        let now = crate::clock::now();
        let Submitted::Open(number) =
            self.commits.submit(&save, [1; 32], WANG, now).await.unwrap()
        else {
            panic!("not taken");
        };
        let open = self.commits.claim("worker", now).await.unwrap().unwrap();
        let on_chain = Outcome::Done {
            tx_hash: None,
            block,
        };
        assert!(self
            .commits
            .settle(seal, number, &open.claim, &on_chain, false, now)
            .await
            .unwrap());
        self.chain.updates.head.store(block, SeqCst);
        self.chain.seed_idata(save.entries.clone(), vec![]);
    }

    async fn reads(&self, seal: SealId, owner: Address) -> (u64, Vec<String>) {
        let told = self.storage.for_boot(seal, owner).await.unwrap().unwrap();
        let read = told.read.into_iter().map(|key| key.account).collect();
        (told.write.unwrap().held_bytes, read)
    }
}

#[tokio::test]
async fn an_agent_moves_with_its_first_save_and_needs_its_card_from_then_on() {
    let attestor = attestor();
    attestor.knows(AGENT, Some(5), WANG, None);
    let (account, card) = attestor.has_a_card_of(AGENT, WANG).await;
    attestor.storage.ready(AGENT, WANG).await.unwrap();
    assert_eq!(attestor.reads(AGENT, WANG).await, (0, vec![]), "it is invited");
    assert_eq!(
        attestor.storage.look(AGENT, WANG).await.unwrap().needed,
        Some(false)
    );

    let files = [("persona", account.as_str(), 5 * MB), ("notes", &account, MB)];
    attestor.saves(AGENT, &["persona"], &files, 7).await;
    attestor.storage.ready(AGENT, WANG).await.unwrap();
    assert_eq!(attestor.reads(AGENT, WANG).await, (6 * MB, vec![]));
    let seen = attestor.storage.look(AGENT, WANG).await.unwrap();
    assert_eq!((seen.needed, seen.held_bytes), (Some(true), Some(6 * MB)));

    attestor.service.hand_back(&card);
    assert_eq!(
        attestor.storage.ready(AGENT, WANG).await,
        Err(StorageError::CardMissing(CardStanding::Ending)),
        "its data is there, and nobody pays for reading it"
    );
}

#[tokio::test]
async fn a_node_that_has_not_seen_the_newest_save_lets_nobody_start() {
    let attestor = attestor();
    attestor.knows(AGENT, Some(5), WANG, None);
    let (account, _) = attestor.has_a_card_of(AGENT, WANG).await;
    attestor.saves(AGENT, &["persona"], &[("persona", &account, MB)], 9).await;
    attestor.chain.updates.head.store(8, SeqCst);
    let away = |said: StorageError| matches!(said, StorageError::Unavailable(_));
    assert!(away(attestor.storage.ready(AGENT, WANG).await.unwrap_err()));
    assert!(away(attestor.storage.for_boot(AGENT, WANG).await.unwrap_err()));
    attestor.chain.updates.head.store(9, SeqCst);
    attestor.storage.ready(AGENT, WANG).await.unwrap();
    assert_eq!(attestor.reads(AGENT, WANG).await, (MB, vec![]));
}

#[tokio::test]
async fn a_clone_reads_its_sources_files_until_it_has_copied_them() {
    let attestor = attestor();
    attestor.knows(AGENT, Some(5), WANG, None);
    let (source, _) = attestor.has_a_card_of(AGENT, WANG).await;
    let files = [("persona", source.as_str(), 5 * MB), ("memory", &source, MB)];
    attestor.saves(AGENT, &["persona", "memory"], &files, 7).await;

    attestor.knows(CLONE, None, LI, Some(AGENT));
    assert_eq!(
        attestor.storage.ready(CLONE, LI).await,
        Err(StorageError::CardMissing(CardStanding::None)),
        "it is on the new storage from the moment it is made"
    );
    let (own, _) = attestor.has_a_card_of(CLONE, LI).await;
    attestor.storage.ready(CLONE, LI).await.unwrap();
    assert_eq!(attestor.reads(CLONE, LI).await, (0, vec![source.clone()]));

    attestor.knows(CLONE, Some(6), LI, Some(AGENT));
    let copied = [("persona", own.as_str(), 5 * MB), ("memory", &own, MB)];
    attestor.saves(CLONE, &["persona", "memory"], &copied, 8).await;
    attestor.storage.ready(CLONE, LI).await.unwrap();
    assert_eq!(
        attestor.reads(CLONE, LI).await,
        (6 * MB, vec![]),
        "the same version, now in its own account"
    );
    assert_eq!(attestor.reads(AGENT, WANG).await, (6 * MB, vec![]));
}

#[tokio::test]
async fn a_merge_reads_what_the_sources_newest_save_names() {
    let attestor = attestor();
    attestor.knows(AGENT, Some(5), WANG, None);
    let (source, _) = attestor.has_a_card_of(AGENT, WANG).await;
    attestor.knows(CLONE, Some(6), LI, None);
    assert_eq!(attestor.storage.for_merge(AGENT, CLONE).await, Ok(None));
    attestor.saves(AGENT, &["persona"], &[("persona", &source, MB)], 7).await;
    let told = attestor.storage.for_merge(AGENT, CLONE).await.unwrap().unwrap();
    assert!(told.write.is_none());
    let read: Vec<_> = told.read.iter().map(|key| key.account.clone()).collect();
    assert_eq!(read, [source]);
}
