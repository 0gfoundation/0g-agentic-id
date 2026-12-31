use super::calls::{self, Mapped};
use super::session::{unavailable, unix_now};
use super::Inner;
use crate::account_service::{AccountError, Deletion, Standing as StandingAnswer};
use alloy::primitives::{Address, B256};
use alloy::sol_types::SolStruct;
use k256::ecdsa::SigningKey;
use serde::Deserialize;

alloy::sol! {
    #[derive(Debug)]
    struct Standing {
        uint64 signedAt;
    }

    #[derive(Debug)]
    struct Delete {
        bytes label;
        bytes32 dataHash;
        uint64 signedAt;
    }
}

#[derive(Deserialize)]
struct StandingBody {
    verdict: String,
    #[serde(default)]
    reason: String,
    #[serde(default, rename = "resetsAt")]
    resets_at: i64,
}

#[derive(Deserialize)]
struct DeletionBody {
    #[serde(rename = "deletedAt")]
    _deleted_at: i64,
}

#[derive(Deserialize)]
struct FlatRefusal {
    #[serde(default)]
    code: String,
    #[serde(default)]
    reason: String,
    #[serde(default, rename = "accountReason")]
    account_reason: Option<String>,
    #[serde(default, rename = "resetsAt")]
    resets_at: Option<i64>,
    #[serde(default)]
    retry: bool,
}

pub(super) fn digest(
    payouts: Address,
    chain_id: u64,
    statement: &impl SolStruct,
) -> [u8; 32] {
    let domain: alloy::sol_types::Eip712Domain = alloy::sol_types::eip712_domain! {
        name: "0G Storage",
        version: "1",
        chain_id: chain_id,
        verifying_contract: payouts,
    };
    statement.eip712_signing_hash(&domain).0
}

pub(crate) fn standing_digest(payouts: Address, chain_id: u64, signed_at: u64) -> [u8; 32] {
    digest(
        payouts,
        chain_id,
        &Standing {
            signedAt: signed_at,
        },
    )
}

/// Our files have no label.
pub(crate) fn delete_digest(
    payouts: Address,
    chain_id: u64,
    hash: B256,
    signed_at: u64,
) -> [u8; 32] {
    digest(
        payouts,
        chain_id,
        &Delete {
            label: Default::default(),
            dataHash: hash,
            signedAt: signed_at,
        },
    )
}

pub(crate) fn standing_signature(key: &[u8; 32], digest: &[u8; 32]) -> String {
    let signing = SigningKey::from_bytes(key.into()).unwrap();
    let (signature, rec) = signing.sign_prehash_recoverable(digest).unwrap();
    let mut bytes = signature.to_bytes().to_vec();
    bytes.push(rec.to_byte());
    format!(
        "0x{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// What the storage service said to a signed request.
pub(super) enum Told {
    Answer(Vec<u8>),
    /// It does nothing for this account or this key now, in the account
    /// service's word.
    Account {
        word: String,
        resets_at: Option<i64>,
    },
    /// What was asked for is not there: its own word, never a page of
    /// something in between.
    Missing,
}

impl Inner {
    pub(crate) async fn standing(
        &self,
        private_key: &[u8; 32],
    ) -> Result<StandingAnswer, AccountError> {
        const OP: &str = "standing";
        let told = self
            .signed(OP, "GET", "/v1/standing", None, private_key, |signed_at| {
                standing_digest(self.settings.payouts, self.chain_id, signed_at)
            })
            .await?;
        match told {
            Told::Answer(answer) => {
                let body: StandingBody = serde_json::from_slice(&answer)
                    .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                match body.verdict.as_str() {
                    "serve" | "stop" => Ok(StandingAnswer {
                        serves: body.verdict == "serve",
                        reason: body.reason,
                        resets_at: (body.resets_at != 0).then_some(body.resets_at),
                    }),
                    _ => Err(unavailable(OP, "the answer cannot be read")),
                }
            }
            Told::Account { word, resets_at } => Ok(StandingAnswer {
                serves: false,
                reason: word,
                resets_at,
            }),
            Told::Missing => Err(unavailable(OP, "status 404")),
        }
    }

    pub(crate) async fn delete_file(
        &self,
        private_key: &[u8; 32],
        hash: B256,
    ) -> Result<Deletion, AccountError> {
        const OP: &str = "delete_file";
        let told = self
            .signed(
                OP,
                "DELETE",
                &format!("/v1/files/{}", hex::encode(hash)),
                None,
                private_key,
                |signed_at| delete_digest(self.settings.payouts, self.chain_id, hash, signed_at),
            )
            .await?;
        match told {
            Told::Answer(answer) => serde_json::from_slice::<DeletionBody>(&answer)
                .map(|_| Deletion::Gone)
                .map_err(|_| unavailable(OP, "the answer cannot be read")),
            Told::Missing => Ok(Deletion::Gone),
            Told::Account { word, .. } => Ok(Deletion::NotServed(word)),
        }
    }

    /// One request to the storage service, signed with a key of the account it
    /// is about. When our clock is off it is signed once more by theirs.
    pub(super) async fn signed(
        &self,
        op: &'static str,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        private_key: &[u8; 32],
        digest_at: impl Fn(u64) -> [u8; 32],
    ) -> Result<Told, AccountError> {
        let mut signed_at = unix_now().max(0) as u64;
        for attempt in 0..2 {
            let signature = standing_signature(private_key, &digest_at(signed_at));
            let raw = self
                .raw(
                    &self.settings.relayer,
                    method,
                    path,
                    None,
                    None,
                    body,
                    &[
                        ("X-0G-Signature", signature),
                        ("X-0G-Signed-At", signed_at.to_string()),
                    ],
                    self.limits.call,
                )
                .await;
            let (status, bytes, date) = match raw {
                Ok(answer) => answer,
                Err(transport) => return Err(unavailable(op, transport.why())),
            };
            match calls::classify(status, &bytes, 200, true) {
                Mapped::Ok(answer) => return Ok(Told::Answer(answer)),
                _ if (400..500).contains(&status) => {
                    if let Ok(flat) = serde_json::from_slice::<FlatRefusal>(&bytes) {
                        if flat.reason == "ACCOUNT" && !flat.retry {
                            if let Some(word) = flat.account_reason {
                                return Ok(Told::Account {
                                    word,
                                    resets_at: flat.resets_at.filter(|t| *t != 0),
                                });
                            }
                        }
                        if status == 404 && flat.code == "NotFound" {
                            return Ok(Told::Missing);
                        }
                        if flat.reason == "AUTHORIZATION_EXPIRED" && attempt == 0 {
                            if let Some(date) = date
                                .as_deref()
                                .and_then(|d| chrono::DateTime::parse_from_rfc2822(d).ok())
                            {
                                signed_at = date.timestamp().max(0) as u64;
                                continue;
                            }
                        }
                    }
                    return Err(unavailable(op, &format!("status {status}")));
                }
                calls::Mapped::Unavailable(why) => return Err(unavailable(op, &why)),
                _ => return Err(unavailable(op, &format!("status {status}"))),
            }
        }
        Err(unavailable(op, "status 401"))
    }
}
