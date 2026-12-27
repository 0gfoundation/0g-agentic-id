use super::calls::{self, Mapped};
use super::session::{unavailable, unix_now};
use super::Inner;
use crate::account_service::{AccountError, Standing as StandingAnswer};
use alloy::primitives::Address;
use alloy::sol_types::SolStruct;
use k256::ecdsa::SigningKey;
use serde::Deserialize;

alloy::sol! {
    #[derive(Debug)]
    struct Standing {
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
struct FlatRefusal {
    #[serde(default)]
    reason: String,
    #[serde(default, rename = "accountReason")]
    account_reason: Option<String>,
    #[serde(default, rename = "resetsAt")]
    resets_at: Option<i64>,
    #[serde(default)]
    retry: bool,
}

pub(crate) fn standing_digest(payouts: Address, chain_id: u64, signed_at: u64) -> [u8; 32] {
    let domain: alloy::sol_types::Eip712Domain = alloy::sol_types::eip712_domain! {
        name: "0G Storage",
        version: "1",
        chain_id: chain_id,
        verifying_contract: payouts,
    };
    Standing {
        signedAt: signed_at,
    }
    .eip712_signing_hash(&domain)
    .0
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

impl Inner {
    pub(crate) async fn standing(
        &self,
        private_key: &[u8; 32],
    ) -> Result<StandingAnswer, AccountError> {
        const OP: &str = "standing";
        let mut signed_at = unix_now().max(0) as u64;
        for attempt in 0..2 {
            let digest = standing_digest(self.settings.payouts, self.chain_id, signed_at);
            let signature = standing_signature(private_key, &digest);
            let raw = self
                .raw(
                    &self.settings.relayer,
                    "GET",
                    "/v1/standing",
                    None,
                    None,
                    None,
                    &[
                        ("X-0G-Signature", signature),
                        ("X-0G-Signed-At", signed_at.to_string()),
                    ],
                    self.limits.call,
                )
                .await;
            let (status, bytes, date) = match raw {
                Ok(answer) => answer,
                Err(transport) => return Err(unavailable(OP, transport.why())),
            };
            match calls::classify(status, &bytes, 200, true) {
                Mapped::Ok(answer) => {
                    let body: StandingBody = serde_json::from_slice(&answer)
                        .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                    return match body.verdict.as_str() {
                        "serve" | "stop" => Ok(StandingAnswer {
                            serves: body.verdict == "serve",
                            reason: body.reason,
                            resets_at: (body.resets_at != 0).then_some(body.resets_at),
                        }),
                        _ => Err(unavailable(OP, "the answer cannot be read")),
                    };
                }
                _ if status == 401 || status == 403 => {
                    let flat: Option<FlatRefusal> = serde_json::from_slice(&bytes).ok();
                    if let Some(flat) = flat {
                        if flat.reason == "ACCOUNT" && !flat.retry {
                            if let Some(word) = flat.account_reason {
                                return Ok(StandingAnswer {
                                    serves: false,
                                    reason: word,
                                    resets_at: flat.resets_at.filter(|t| *t != 0),
                                });
                            }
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
                    return Err(unavailable(OP, &format!("status {status}")));
                }
                calls::Mapped::Unavailable(why) => return Err(unavailable(OP, &why)),
                _ => return Err(unavailable(OP, &format!("status {status}"))),
            }
        }
        Err(unavailable(OP, "status 401"))
    }
}
