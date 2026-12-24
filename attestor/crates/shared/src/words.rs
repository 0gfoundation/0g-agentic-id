//! What everybody may read: a row and an event never carry a host, an
//! address or a URL of this attestor or of its neighbours. Texts of chain
//! reverts, hashes, seal ids, 0x addresses and times stay as they are.

use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            Regex::new(r"\w+://[^\s()\[\]{}<>]+").unwrap(),
            Regex::new(r"\b(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?::\d{1,5})?\b").unwrap(),
            Regex::new(r"\b[0-9A-Fa-f][0-9A-Fa-f:]*::[0-9A-Fa-f:.]*").unwrap(),
            Regex::new(r"\b::[0-9A-Fa-f:]*[0-9A-Fa-f]\b").unwrap(),
            Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b").unwrap(),
            Regex::new(r"\b(?:[a-zA-Z0-9][a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}:\d{1,5}\b").unwrap(),
            Regex::new(r"\b[a-zA-Z][a-zA-Z0-9-]*:\d{4,5}\b").unwrap(),
            Regex::new(r"\[…\]:\d{1,5}").unwrap(),
        ]
    })
}

/// Every URL, IPv4 or IPv6 address and `host:port` in `text` becomes `…`.
pub fn without_addresses(text: &str) -> String {
    let mut out = text.to_string();
    for pattern in patterns() {
        out = pattern.replace_all(&out, "…").into_owned();
    }
    out
}

/// The stage as everybody reads it: a failure or a stop that settled
/// carries its reason cleaned of hosts and addresses; everything else goes
/// through as it is.
fn stage_for_everybody(stage: crate::types::StageStatus) -> crate::types::StageStatus {
    match stage {
        crate::types::StageStatus::Failed { at, reason } => crate::types::StageStatus::Failed {
            at,
            reason: without_addresses(&reason),
        },
        crate::types::StageStatus::Stopped { at, reason } => crate::types::StageStatus::Stopped {
            at,
            reason: without_addresses(&reason),
        },
        other => other,
    }
}

impl crate::types::Deployment {
    /// The copy everybody may read: the same row with the reason of each
    /// stage and the last refusal cleaned of hosts and addresses. What the
    /// container itself reported stays its own words.
    pub fn for_everybody(self) -> Self {
        let mut d = self;
        d.storage_stage = stage_for_everybody(d.storage_stage);
        d.mint_stage = stage_for_everybody(d.mint_stage);
        d.container_stage = stage_for_everybody(d.container_stage);
        d.last_provision_error = d.last_provision_error.map(|text| without_addresses(&text));
        d
    }
}

impl crate::events::WsEvent {
    /// The copy everybody may read: a warning or a failure of a track with
    /// its reason cleaned of hosts and addresses.
    pub fn for_everybody(self) -> Self {
        use crate::events::WsEvent;
        match self {
            WsEvent::StorageFailed { seal_id, reason } => WsEvent::StorageFailed {
                seal_id,
                reason: without_addresses(&reason),
            },
            WsEvent::MintFailed { seal_id, reason } => WsEvent::MintFailed {
                seal_id,
                reason: without_addresses(&reason),
            },
            WsEvent::ContainerStopped { seal_id, reason } => WsEvent::ContainerStopped {
                seal_id,
                reason: without_addresses(&reason),
            },
            WsEvent::ContainerFailed { seal_id, reason } => WsEvent::ContainerFailed {
                seal_id,
                reason: without_addresses(&reason),
            },
            WsEvent::ContainerWarning { seal_id, reason } => WsEvent::ContainerWarning {
                seal_id,
                reason: without_addresses(&reason),
            },
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::without_addresses;

    #[test]
    fn addresses_and_urls_go_and_the_rest_stays() {
        for (before, after) in [
            (
                "error sending request for url (https://evmrpc-testnet.0g.ai/)",
                "error sending request for url (…)",
            ),
            (
                "error sending request for url (http://10.1.2.3:8545/xyz?y=1)",
                "error sending request for url (…)",
            ),
            ("cannot reach 10.1.2.3 right now", "cannot reach … right now"),
            (
                "cannot reach 10.1.2.3:8545 right now",
                "cannot reach … right now",
            ),
            (
                "broker.example.com:443 said no",
                "… said no",
            ),
            (
                "the host [2001:db8::1]:8080 is silent",
                "the host … is silent",
            ),
            ("2001:db8::1 is silent", "… is silent"),
            (
                "broker.example.com:8443/v1/keys?api_key=SECRET said 500",
                "… said 500",
            ),
            ("10.1.2.3:8545/v1/SECRET said 500", "… said 500"),
            (
                "dns error: no record found for broker.example.com",
                "dns error: no record found for …",
            ),
            (
                "certificate not valid for name \"rpc.internal.example\"",
                "certificate not valid for name \"…\"",
            ),
            ("tcp connect to localhost:80 failed", "tcp connect to … failed"),
            ("tcp connect to localhost failed", "tcp connect to … failed"),
            ("tcp connect to [::1]:8080 failed", "tcp connect to … failed"),
            ("tcp connect to ::1 failed", "tcp connect to … failed"),
            (
                "std::io::Error in jobs.rs of v0.7.0: e.g. a settings.json without a model",
                "std::io::Error in jobs.rs of v0.7.0: e.g. a settings.json without a model",
            ),
            (
                "execution reverted: NotThePayer()",
                "execution reverted: NotThePayer()",
            ),
            (
                "at 2026-12-24T08:32:11Z the seal 9cC5e35df899cF66Ad46772CCA6895C6D6588b15 was told",
                "at 2026-12-24T08:32:11Z the seal 9cC5e35df899cF66Ad46772CCA6895C6D6588b15 was told",
            ),
            (
                "hash 0x2ab7f05ba6560ef2b21aa1b52fcc96db51cfa0b3 stays",
                "hash 0x2ab7f05ba6560ef2b21aa1b52fcc96db51cfa0b3 stays",
            ),
            (
                "12:34:56 and 08:32:11 are times, not addresses",
                "12:34:56 and 08:32:11 are times, not addresses",
            ),
            (
                "sandbox 0x734 refused: Vec::<u8> of 128 bytes",
                "sandbox 0x734 refused: Vec::<u8> of 128 bytes",
            ),
        ] {
            assert_eq!(without_addresses(before), after, "{before}");
        }
    }

    #[test]
    fn no_field_of_a_public_row_names_a_host() {
        use crate::types::StageStatus;
        let at = chrono::Utc::now();
        let words = |what: &str| format!("{what}: no answer from https://10.1.2.3:8545/");
        let mut row = crate::mocks::deployment_fixture(Default::default());
        row.storage_stage = StageStatus::Failed { at, reason: words("storage") };
        row.mint_stage = StageStatus::Failed { at, reason: words("mint") };
        row.container_stage = StageStatus::Stopped { at, reason: words("container") };
        row.last_provision_error = Some(words("stop refused"));
        row.last_provision_refusal = Some(words("provision refused"));
        row.container_status = Some(crate::types::ContainerStatus {
            level: crate::types::ContainerReportStatus::Warning,
            reason: Some(words("stop failed")),
            at,
        });
        let row = serde_json::to_string(&row.for_everybody()).unwrap();
        for what in [
            "storage",
            "mint",
            "container",
            "stop refused",
            "provision refused",
            "stop failed",
        ] {
            assert!(row.contains(&format!("{what}: no answer from …")), "{row}");
        }
        assert!(!row.contains("10.1.2.3"), "{row}");
    }
}
