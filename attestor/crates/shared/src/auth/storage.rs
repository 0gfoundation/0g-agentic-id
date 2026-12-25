//! The message an owner signs about an agent's storage
//! (`X-Auth-Message`, EIP-191 in `X-Auth-Signature`):
//! `"AgenticID.Storage.v1:0x<sealId>:<unix seconds>:<what>"`, where what is
//! `read`, `open` or `accept-<id of the offer>`. So a captured request does
//! what it did and nothing else.

use crate::types::SealId;
use std::str::FromStr;

pub const STORAGE_DOMAIN: &str = "AgenticID.Storage.v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageAct {
    Read,
    Open,
    Accept(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageMessage {
    pub seal_id: SealId,
    pub timestamp: i64,
    pub act: StorageAct,
}

pub fn storage_message(seal_id: SealId, timestamp: i64, act: &StorageAct) -> String {
    let what = match act {
        StorageAct::Read => "read".to_string(),
        StorageAct::Open => "open".to_string(),
        StorageAct::Accept(offer) => format!("accept-{offer}"),
    };
    format!("{STORAGE_DOMAIN}:{seal_id:#x}:{timestamp}:{what}")
}

pub fn parse_storage_message(msg: &str) -> anyhow::Result<StorageMessage> {
    let parts: Vec<&str> = msg.split(':').collect();
    let [domain, seal_id, timestamp, what] = parts[..] else {
        anyhow::bail!(
            "X-Auth-Message must be \"{STORAGE_DOMAIN}:0x<sealId>:<unix seconds>:<what>\""
        );
    };
    anyhow::ensure!(
        domain == STORAGE_DOMAIN,
        "X-Auth-Message must begin with {STORAGE_DOMAIN}"
    );
    let act = match what {
        "read" => StorageAct::Read,
        "open" => StorageAct::Open,
        _ => match what.strip_prefix("accept-") {
            Some(offer) if !offer.is_empty() => StorageAct::Accept(offer.to_string()),
            _ => anyhow::bail!("X-Auth-Message must end with read, open or accept-<offer>"),
        },
    };
    Ok(StorageMessage {
        seal_id: SealId::from_str(seal_id)
            .map_err(|e| anyhow::anyhow!("bad sealId in X-Auth-Message: {e}"))?,
        timestamp: timestamp
            .parse()
            .map_err(|e| anyhow::anyhow!("bad timestamp in X-Auth-Message: {e}"))?,
        act,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_says_one_thing() {
        let agent = SealId::repeat_byte(0xab);
        let id = "01a2aca3-50b1-7315-952e-6da267aba852";
        for (act, text) in [
            (StorageAct::Read, "read".to_string()),
            (StorageAct::Open, "open".to_string()),
            (StorageAct::Accept(id.into()), format!("accept-{id}")),
        ] {
            let message = storage_message(agent, 1_798_190_000, &act);
            assert_eq!(
                message,
                format!(
                    "AgenticID.Storage.v1:0x{}:1798190000:{text}",
                    "ab".repeat(32)
                )
            );
            let parsed = parse_storage_message(&message).unwrap();
            assert_eq!((parsed.seal_id, parsed.act), (agent, act));
            assert_eq!(parsed.timestamp, 1_798_190_000);
        }
        let seal = format!("0x{}", "ab".repeat(32));
        for bad in [
            String::new(),
            format!("AgenticID.Settings.v1:{seal}:1:0"),
            format!("AgenticID.Storage.v1:{seal}:1"),
            format!("AgenticID.Storage.v1:{seal}:1:read:x"),
            format!("AgenticID.Storage.v1:{seal}:x:read"),
            format!("AgenticID.Storage.v1:0x12:1:read"),
            format!("AgenticID.Storage.v1:{seal}:1:accept-"),
            format!("AgenticID.Storage.v1:{seal}:1:leave"),
        ] {
            assert!(parse_storage_message(&bad).is_err(), "{bad}");
        }
    }
}
