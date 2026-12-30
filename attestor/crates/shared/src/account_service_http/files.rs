use super::calls::Transport;
use super::session::{refused, unavailable};
use super::standing::{digest, Told};
use super::Inner;
use crate::account_service::{AccountError, StoredFile};
use alloy::primitives::{Address, B256};
use bytes::{Bytes, BytesMut};
use serde::Deserialize;

alloy::sol! {
    #[derive(Debug)]
    struct HotDownload {
        bytes32 dataHash;
        uint64 signedAt;
    }
}

const OP: &str = "read_file";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ticket {
    url: String,
    file_size: u64,
    chunk_size: u64,
}

pub(crate) fn read_digest(
    payouts: Address,
    chain_id: u64,
    hash: B256,
    signed_at: u64,
) -> [u8; 32] {
    digest(
        payouts,
        chain_id,
        &HotDownload {
            dataHash: hash,
            signedAt: signed_at,
        },
    )
}

pub(crate) fn safe_address(url: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(url).ok()?;
    let host = url.host_str()?;
    let here = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    (url.scheme() == "https" || url.scheme() == "http" && here).then_some(url)
}

impl Inner {
    pub(crate) async fn read_file(
        &self,
        private_key: &[u8; 32],
        hash: B256,
        most_bytes: u64,
    ) -> Result<Option<StoredFile>, AccountError> {
        let told = self
            .signed(
                OP,
                "POST",
                &format!("/v1/hot/{}", hex::encode(hash)),
                Some(&serde_json::json!({})),
                private_key,
                |signed_at| read_digest(self.settings.payouts, self.chain_id, hash, signed_at),
            )
            .await?;
        let ticket: Ticket = match told {
            Told::Answer(answer) => serde_json::from_slice(&answer)
                .map_err(|_| unavailable(OP, "the answer cannot be read"))?,
            Told::Missing => return Ok(None),
            Told::Account { word, .. } => return Err(refused(OP, word)),
        };
        if ticket.file_size > most_bytes {
            return Err(unavailable(OP, "the file is larger than it was said to be"));
        }
        let url = safe_address(&ticket.url)
            .ok_or_else(|| unavailable(OP, "the ticket names no https address"))?;
        let bytes = self.from_a_node(url, ticket.file_size as usize).await?;
        Ok(Some(StoredFile {
            bytes,
            chunk_size: ticket.chunk_size,
        }))
    }

    async fn from_a_node(&self, url: reqwest::Url, size: usize) -> Result<Bytes, AccountError> {
        let lost = |e: reqwest::Error| unavailable(OP, Transport::of(&e).why());
        let mut answer = self
            .client
            .get(url)
            .timeout(self.limits.call)
            .send()
            .await
            .map_err(lost)?;
        if answer.status() != reqwest::StatusCode::OK {
            let status = answer.status().as_u16();
            return Err(unavailable(OP, &format!("a storage node: status {status}")));
        }
        let mut bytes = BytesMut::with_capacity(size);
        while let Some(part) = answer.chunk().await.map_err(lost)? {
            if bytes.len() + part.len() > size {
                return Err(unavailable(OP, "a storage node sent more than the file"));
            }
            bytes.extend_from_slice(&part);
        }
        if bytes.len() != size {
            return Err(unavailable(OP, "a storage node sent less than the file"));
        }
        Ok(bytes.freeze())
    }
}
