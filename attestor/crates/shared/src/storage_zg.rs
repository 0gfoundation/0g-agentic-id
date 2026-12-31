use crate::traits::StorageClient;
use crate::types::EntryCall;
use alloy::primitives::{Address, Bytes, B256, U256};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ethers::middleware::SignerMiddleware;
use ethers::providers::{Http, Provider};
use ethers::signers::{LocalWallet, Signer};
use ethers::types::H256;
use zg_storage_client::cmd::upload::{FinalityRequirement, UploadOption};
use zg_storage_client::contracts::flow::ZgsFlow;
use zg_storage_client::contracts::market::Market;
use zg_storage_client::common::shard::check_replica;
use zg_storage_client::core::flow::Flow;
use zg_storage_client::core::in_mem::DataInMemory;
use zg_storage_client::indexer::client::IndexerClient;

type Web3Client = Arc<SignerMiddleware<Provider<Http>, LocalWallet>>;

const PUT_TIMEOUT: Duration = Duration::from_secs(600);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);
const CONTRACTS_STAY: Duration = Duration::from_secs(10 * 60);
const MOST_FOR_A_FILE: U256 = U256::from_limbs([100_000_000_000_000_000, 0, 0, 0]);

fn chain_provider(chain_rpc: &str, rpc_timeout: Duration) -> Result<Provider<Http>> {
    let url = reqwest_legacy::Url::parse(chain_rpc)
        .with_context(|| format!("invalid ATTESTOR_CHAIN_RPC: {chain_rpc}"))?;
    let client = reqwest_legacy::Client::builder()
        .connect_timeout(crate::nonce_submit::CONNECT_TIMEOUT)
        .timeout(rpc_timeout)
        .build()?;
    Ok(Provider::new(Http::new_with_client(url, client)))
}

#[derive(Clone, Copy, Debug)]
struct Contracts {
    flow: ethers::types::Address,
    market: ethers::types::Address,
}

pub struct ZgStorage {
    owns_nothing: Web3Client,
    submitter: Address,
    chain_id: u64,
    indexer: IndexerClient,
    flow: Option<Address>,
    contracts: tokio::sync::Mutex<Option<(Instant, Contracts)>>,
}

impl ZgStorage {
    pub async fn connect(
        chain_rpc: &str,
        chain_id: u64,
        submitter: Address,
        indexer_url: String,
        flow: Option<Address>,
    ) -> Result<Self> {
        let provider = chain_provider(chain_rpc, crate::nonce_submit::RPC_TIMEOUT)?;
        let wallet = LocalWallet::new(&mut ethers::core::rand::thread_rng()).with_chain_id(chain_id);
        let indexer = IndexerClient::new(&indexer_url)
            .await
            .with_context(|| format!("indexer connect {indexer_url}"))?;
        Ok(Self {
            owns_nothing: Arc::new(SignerMiddleware::new(provider, wallet)),
            submitter,
            chain_id,
            indexer,
            flow,
            contracts: tokio::sync::Mutex::new(None),
        })
    }

    async fn contracts(&self) -> Result<Contracts> {
        let mut known = self.contracts.lock().await;
        if let Some((at, contracts)) = *known {
            if at.elapsed() < CONTRACTS_STAY {
                return Ok(contracts);
            }
        }
        let contracts = within(LOOKUP_TIMEOUT, "the contracts of the storage", async {
            let nodes = self.indexer.select_nodes(1, &[]).await?;
            let node = nodes.first().context("the storage index names no node")?;
            let status = node.get_status().await?;
            anyhow::ensure!(
                status.network_identity.chain_id == self.chain_id,
                "the storage node {} is on chain {}, the attestor on {}",
                node.url,
                status.network_identity.chain_id,
                self.chain_id
            );
            let flow = status.network_identity.flow_address;
            is_the_one_to_pay(Address::from_slice(flow.as_bytes()), self.flow)?;
            let market = ZgsFlow::new(flow, self.owns_nothing.clone()).market().call().await?;
            Ok(Contracts { flow, market })
        })
        .await?;
        *known = Some((Instant::now(), contracts));
        Ok(contracts)
    }
}

fn is_the_one_to_pay(named: Address, flow: Option<Address>) -> Result<()> {
    anyhow::ensure!(
        flow.is_none_or(|flow| flow == named),
        "a storage node names the contract {named}; ATTESTOR_STORAGE_FLOW_ADDR names another"
    );
    Ok(())
}

fn is_a_price(value: U256, bytes: usize) -> Result<()> {
    anyhow::ensure!(
        value <= MOST_FOR_A_FILE,
        "the storage asks {value} wei for a file of {bytes} bytes; the attestor pays {MOST_FOR_A_FILE} at most"
    );
    Ok(())
}

async fn within<T>(
    limit: Duration,
    what: &'static str,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| anyhow::anyhow!("{what}: no answer within {} s", limit.as_secs()))?
}

#[async_trait]
impl StorageClient for ZgStorage {
    async fn compute_root(&self, data: &[u8]) -> Result<B256> {
        let mem = Arc::new(DataInMemory::new(data.to_vec())?);
        let root = DataInMemory::merkle_root(mem)
            .await
            .context("compute merkle root")?;
        Ok(B256::from_slice(root.as_bytes()))
    }

    async fn holds(&self, root: B256) -> Result<bool> {
        is_held(&self.indexer, root).await
    }

    async fn knows(&self, root: B256) -> Result<bool> {
        within(LOOKUP_TIMEOUT, "the storage nodes", async {
            let nodes = self.indexer.select_nodes(1, &[]).await?;
            for node in &nodes {
                if node.get_file_info(H256::from_slice(root.as_slice())).await?.is_none() {
                    return Ok(false);
                }
            }
            Ok(!nodes.is_empty())
        })
        .await
    }

    async fn entry_for(&self, content: &[u8]) -> Result<EntryCall> {
        within(LOOKUP_TIMEOUT, "the call that registers a file", async {
            let contracts = self.contracts().await?;
            let mem = Arc::new(DataInMemory::new(content.to_vec())?);
            let submitter = ethers::types::Address::from_slice(self.submitter.as_slice());
            let submission = Flow::new(mem, vec![]).create_submission(submitter).await?;
            let price = Market::new(contracts.market, self.owns_nothing.clone())
                .price_per_sector()
                .call()
                .await?;
            let mut value = [0u8; 32];
            submission.fee(&price).to_big_endian(&mut value);
            let value = U256::from_be_bytes(value);
            is_a_price(value, content.len())?;
            let input = ZgsFlow::new(contracts.flow, self.owns_nothing.clone())
                .submit(submission)
                .calldata()
                .context("the call cannot be encoded")?;
            Ok(EntryCall {
                to: Address::from_slice(contracts.flow.as_bytes()),
                value,
                input: Bytes::from(input.0),
            })
        })
        .await
    }

    async fn put(&self, content: Vec<u8>) -> Result<()> {
        let mem = Arc::new(DataInMemory::new(content)?);
        let option = UploadOption {
            tags: vec![],
            finality_required: FinalityRequirement::TransactionPacked,
            task_size: 10,
            expected_replica: 1,
            skip_tx: true,
            ..Default::default()
        };
        let contracts = self.contracts().await?;
        within(PUT_TIMEOUT, "the upload to the storage", async {
            self.indexer
                .upload(
                    self.owns_nothing.clone(),
                    mem,
                    &option,
                    Some(contracts.flow),
                    Some(contracts.market),
                )
                .await
                .map(|_| ())
        })
        .await
    }
}

async fn is_held(indexer: &IndexerClient, root: B256) -> Result<bool> {
    let lookup = indexer.get_file_locations(H256::from_slice(root.as_slice()));
    match tokio::time::timeout(LOOKUP_TIMEOUT, lookup)
        .await
        .context("the storage index did not answer")?
    {
        Ok(nodes) => {
            let shards: Vec<_> = nodes
                .into_iter()
                .flatten()
                .map(|n| n.config)
                .filter(|shard| shard.is_valid())
                .collect();
            Ok(!shards.is_empty() && check_replica(&shards, 1))
        }
        Err(e) if e.message.to_lowercase().contains("file not found") => Ok(false),
        Err(e) => Err(anyhow::anyhow!("the storage index could not be read: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn index_answering(status: &'static str, body: &'static str) -> IndexerClient {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                let read = stream.read(&mut request).await.unwrap();
                let text = String::from_utf8_lossy(&request[..read]).to_string();
                if !text.contains("indexer_getFileLocations") {
                    let more = stream.read(&mut request).await.unwrap();
                    assert!(String::from_utf8_lossy(&request[..more]).contains("getFileLocations"));
                }
                let answer = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        IndexerClient::new(&url).await.unwrap()
    }

    #[tokio::test]
    async fn only_the_index_itself_can_say_that_a_file_is_missing() {
        let root = B256::repeat_byte(0x5e);
        let nodes = |shards: &[(u64, u64)]| {
            let each: Vec<_> = shards
                .iter()
                .map(|(id, of)| serde_json::json!({"url": "http://n:5678", "config": {"shardId": id, "numShard": of}, "latency": 1, "since": 0}))
                .collect();
            let answer = serde_json::json!({"jsonrpc": "2.0", "id": 0, "result": each}).to_string();
            &*Box::leak(answer.into_boxed_str())
        };
        for (shards, whole) in [
            (&[(0, 1)][..], true),
            (&[(1, 2), (0, 2)], true),
            (&[(1, 2), (1, 2)], false),
            (&[(0, 2), (1, 4)], false),
            (&[(0, 2), (1, 4), (3, 4)], true),
            (&[(0, 3), (1, 3), (2, 3)], false),
            (&[(0, 2), (1, 3), (1, 2), (7, 4), (0, 0)], true),
        ] {
            let index = index_answering("200 OK", nodes(shards)).await;
            assert_eq!(is_held(&index, root).await.unwrap(), whole, "{shards:?}");
        }
        for missing in [
            r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"file not found"}}"#,
            r#"{"jsonrpc":"2.0","id":0,"result":[]}"#,
            r#"{"jsonrpc":"2.0","id":0,"result":null}"#,
        ] {
            let index = index_answering("200 OK", missing).await;
            assert!(!is_held(&index, root).await.unwrap(), "{missing}");
        }
        for (status, unclear) in [
            ("200 OK", r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"no trusted node"}}"#),
            ("404 Not Found", "<h1>404 Not Found</h1>"),
            ("502 Bad Gateway", "bad gateway"),
        ] {
            let index = index_answering(status, unclear).await;
            is_held(&index, root).await.expect_err(unclear);
        }
    }

    #[tokio::test]
    #[ignore = "asks the public testnet index"]
    async fn live_roundtrip_of_a_lookup() {
        let index = IndexerClient::new("https://indexer-storage-testnet-turbo.0g.ai")
            .await
            .unwrap();
        let stored: B256 = "0x9a115494bb6dbcb108186e2a0475d68172de7d934394c0179cb56358451e8ac2"
            .parse()
            .unwrap();
        assert!(is_held(&index, stored).await.unwrap());
        assert!(!is_held(&index, B256::repeat_byte(0x5e)).await.unwrap());
    }

    #[tokio::test]
    #[ignore = "asks the public testnet"]
    async fn live_roundtrip_of_the_call_that_registers_a_file() {
        let submitter = Address::repeat_byte(0x11);
        let storage = ZgStorage::connect(
            "https://evmrpc-testnet.0g.ai",
            16602,
            submitter,
            "https://indexer-storage-testnet-turbo.0g.ai".into(),
            Some("0x22e03a6a89b950f1c82ec5e74f8eca321a105296".parse().unwrap()),
        )
        .await
        .unwrap();
        let content = vec![7u8; 1000];
        let call = storage.entry_for(&content).await.unwrap();
        assert_ne!(call.to, Address::ZERO);
        assert!(call.value > U256::ZERO);
        let root = storage.compute_root(&content).await.unwrap();
        assert!(
            call.input.windows(32).any(|w| w == submitter.into_word().as_slice()),
            "the call names whoever submits it"
        );
        assert!(!storage.knows(root).await.unwrap());
        let paid = storage.put(content).await.expect_err("nobody registered it");
        assert!(!storage.knows(root).await.unwrap(), "{paid:#}");
    }

    #[test]
    fn a_node_that_lies_gets_nothing_from_the_wallet() {
        let (ours, theirs) = (Address::repeat_byte(1), Address::repeat_byte(2));
        is_the_one_to_pay(ours, Some(ours)).unwrap();
        is_the_one_to_pay(theirs, None).unwrap();
        is_the_one_to_pay(theirs, Some(ours)).unwrap_err();
        let of_32_mb = U256::from(30_733_644_962u64) * U256::from((32u64 << 20) / 256);
        is_a_price(of_32_mb, 32 << 20).unwrap();
        is_a_price(MOST_FOR_A_FILE, 1).unwrap();
        is_a_price(MOST_FOR_A_FILE + U256::from(1u64), 1).unwrap_err();
    }

    #[tokio::test]
    async fn a_node_that_does_not_answer_ends_the_wait() {
        let none = within(Duration::from_millis(20), "the node", std::future::pending::<Result<()>>());
        let error = none.await.unwrap_err().to_string();
        assert!(error.contains("the node: no answer"), "{error}");
        assert_eq!(within(Duration::from_secs(1), "the node", async { Ok(7u8) }).await.unwrap(), 7);
    }
}
