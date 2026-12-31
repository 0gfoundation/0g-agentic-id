//! The rules over the real list of an agent's files: what its saves left on
//! the chain. The other tests here are told by a stand-in which files there
//! are.

use super::rows::MemoryStorageStore;
use super::tests::{settings, KEYS};
use super::AccountStorage;
use crate::account_service::mocks::MockAccountService;
use crate::agent_storage::{AgentStorage as _, CardStanding, OwnersOnChain, StorageError, Whose};
use crate::commits::{
    AgentCommit, CommitStore as _, FilesOnChain, InMemoryCommitStore, Outcome, Submitted,
};
use crate::kms::MockKmsClient;
use crate::agent_storage::{AgentFiles as _, AgentOwners as _};
use crate::mocks::{deployment_fixture, reverted, InMemoryDeploymentRepo, MockChain};
use crate::types::{CloneRetryParams, SealId, StageStatus};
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
    let told = attestor.storage.for_boot(AGENT, WANG).await.unwrap().unwrap().files;
    let named: Vec<_> = told.iter().map(|f| (f.hash, f.size)).collect();
    assert_eq!(named, [(hash("notes"), MB), (hash("persona"), 5 * MB)]);
    let seen = attestor.storage.look(AGENT, WANG).await.unwrap();
    assert_eq!((seen.needed, seen.held_bytes), (Some(true), Some(6 * MB)));

    attestor.service.hand_back(&card);
    assert_eq!(
        attestor.storage.ready(AGENT, WANG).await,
        Err(StorageError::CardMissing(CardStanding::Ending)),
        "its data is there, and nobody pays for reading it"
    );
}

#[tokio::test(start_paused = true)]
async fn an_agent_in_order_is_asked_about_everything_at_once() {
    let attestor = attestor();
    attestor.knows(AGENT, Some(5), WANG, None);
    let (account, card) = attestor.has_a_card_of(AGENT, WANG).await;
    attestor.saves(AGENT, &["persona"], &[("persona", &account, MB)], 7).await;
    let takes = std::time::Duration::from_millis(400);
    *attestor.chain.answers_after.lock().unwrap() = takes;
    attestor.service.slow_down("cards", takes);
    attestor.service.slow_down("standing", takes);
    let before = attestor.service.calls().len();
    for resumes in [false, true] {
        let began = tokio::time::Instant::now();
        match resumes {
            true => attestor.storage.ready_to_resume(AGENT, WANG).await.unwrap(),
            false => attestor.storage.ready(AGENT, WANG).await.unwrap(),
        }
        assert!(began.elapsed() < takes * 3 / 2, "{:?}", began.elapsed());
    }
    let asked = attestor.service.calls()[before..].to_vec();
    assert_eq!(asked.len(), 4, "the cards and the key, once for each: {asked:?}");

    attestor.service.hand_back(&card);
    assert!(attestor.storage.ready(AGENT, WANG).await.is_err(), "the card is what counts");
}

#[tokio::test(start_paused = true)]
async fn a_clone_in_order_is_asked_about_its_source_s_files_at_the_same_time() {
    let attestor = attestor();
    attestor.knows(AGENT, Some(5), WANG, None);
    let (source, paid) = attestor.has_a_card_of(AGENT, WANG).await;
    attestor.saves(AGENT, &["persona"], &[("persona", &source, MB)], 7).await;
    attestor.knows(CLONE, None, LI, Some(AGENT));
    attestor.has_a_card_of(CLONE, LI).await;
    let made = attestor.service.calls().len();
    attestor.storage.ready(CLONE, LI).await.unwrap();
    let asked = attestor.service.calls()[made..].to_vec();
    assert_eq!(asked.len(), 4, "the cards, a key for the source's files, both keys: {asked:?}");

    let takes = std::time::Duration::from_millis(400);
    *attestor.chain.answers_after.lock().unwrap() = takes / 2;
    attestor.service.slow_down("cards", takes * 2);
    attestor.service.slow_down("standing", takes);
    for (resumes, questions) in [(false, 3), (true, 2)] {
        let before = attestor.service.calls().len();
        let began = tokio::time::Instant::now();
        match resumes {
            true => attestor.storage.ready_to_resume(CLONE, LI).await.unwrap(),
            false => attestor.storage.ready(CLONE, LI).await.unwrap(),
        }
        assert!(began.elapsed() < takes * 9 / 4, "{:?}", began.elapsed());
        let asked = attestor.service.calls()[before..].to_vec();
        assert_eq!(asked.len(), questions, "each once: {asked:?}");
    }

    attestor.service.hand_back(&paid);
    assert!(
        matches!(
            attestor.storage.ready(CLONE, LI).await,
            Err(StorageError::Refused { whose: Whose::Agent(AGENT), .. })
        ),
        "nobody pays for the source's files any more"
    );
    attestor.storage.ready_to_resume(CLONE, LI).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_node_that_has_not_heard_of_a_new_agent_is_asked_again() {
    for (minted_ago, is_known) in [(5, true), (90, false)] {
        let attestor = attestor();
        let mut agent = deployment_fixture(AGENT);
        agent.agent_id = Some(U256::from(5));
        agent.mint_stage = StageStatus::Confirmed {
            at: crate::clock::now() - chrono::Duration::seconds(minted_ago),
        };
        attestor.deployments.seed(agent);
        attestor.chain.set_owner_of(WANG);
        let (chain, deployments) = (attestor.chain.clone(), attestor.deployments.clone());
        let owners = OwnersOnChain { chain: chain.clone(), deployments: deployments.clone() };
        let files = FilesOnChain { commits: attestor.commits.clone(), chain, deployments };
        attestor.chain.owner_of_reverts_first.store(2, SeqCst);
        assert_eq!(owners.owner_now(AGENT).await.ok(), is_known.then_some(Some(WANG)));
        attestor.chain.updates.reads.lock().unwrap().push(Err(reverted()));
        assert_eq!(files.current_files(AGENT).await.ok(), is_known.then(Vec::new));
    }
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
