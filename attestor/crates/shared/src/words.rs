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
            Regex::new(r"\B::1\b").unwrap(),
            Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(/[^\s()\[\]{}<>]*)?").unwrap(),
            Regex::new(
                r"\b(?:[a-zA-Z0-9][a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}(?::\d{1,5})(/[^\s()\[\]{}<>]*)?",
            )
            .unwrap(),
            Regex::new(r"\blocalhost(?::\d{1,5})?").unwrap(),
            Regex::new(
                r"\b(?:[a-zA-Z0-9][a-zA-Z0-9-]*\.)+(?:com|net|org|io|ai|dev|app|cloud|xyz|internal|local|lan|svc|example)\b",
            )
            .unwrap(),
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
    /// stage, the last refusals and the container's report cleaned of hosts
    /// and addresses.
    pub fn for_everybody(self) -> Self {
        let mut d = self;
        d.storage_stage = stage_for_everybody(d.storage_stage);
        d.mint_stage = stage_for_everybody(d.mint_stage);
        d.container_stage = stage_for_everybody(d.container_stage);
        d.last_provision_error = d.last_provision_error.map(|text| without_addresses(&text));
        d.last_provision_refusal = d
            .last_provision_refusal
            .map(|text| without_addresses(&text));
        d.container_status = d.container_status.map(|mut report| {
            report.reason = report.reason.map(|text| without_addresses(&text));
            report
        });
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
                "rpc.somewhere.tech:8545/v1/SECRET said 500",
                "… said 500",
            ),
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
    fn constant_sentences_that_reach_a_row_stay_word_for_word() {
        let sentences = [
            "the attestor could not finish it; sign it again",
            "the agent's owner or operators changed while it was under way; look at the agent and try again",
            "the chain did not answer; sign it again",
            "its deploy did not finish, and only its owner's wallet can finish it",
            "the chain dropped its mint transaction; retry the deploy",
            "nothing is left to mint it from; create the agent again",
            "it gave no reason",
            "the attestor was restarted while it was at it; sign it again",
            "the attestor was restarted while it was at it; look at the agent and reset it again",
            "the request ran out before its turn came; sign it again",
            "another start of this sandbox is still under way; try again in a moment",
            "a sandbox cannot change its placement",
            "a signed create names no sandbox",
            "the signed message is not a request",
            "the signed request is for something else",
            "the signed request has expired; sign again",
            "the signed request may be valid for 5 minutes at most; sign again",
            "the signed request needs a nonce of 1 to 128 bytes",
            "the signed request was used already; sign again",
            "the signed request is nearly used up; a reset needs it valid for 45 more seconds; sign again",
            "the signed sandbox is not this agent's current sandbox; refresh and sign again",
            "this sandbox is paid another way than the signed request says; refresh and sign again",
            "owner envelope targets another provider; refresh config and sign again",
            "sandbox authorization changed during create",
            "the sandbox broker is not available right now; try again",
            "the sandbox's provider did not answer a moment ago",
            "the sandbox broker or its provider did not answer in time",
            "the sandbox broker or its provider cannot do this at the moment; try again later",
            "the sandbox broker takes no requests from AgentDNA at the moment; try again later",
            "the sandbox broker cannot look up its providers at the moment; try again later",
            "the sandbox provider did not answer in time; a sandbox that still comes up is deleted; try again in a few minutes",
            "the sandbox provider changed its offer while the sandbox was created; try again",
            "the sandbox was stopped while this start was on its way; start it again if it should run",
            "no sandbox provider could take the agent just now, and nothing was bought; try again later",
            "no sandbox provider offers what this agent needs at the moment; try again later",
            "the price has risen above the highest you signed for; look at it again and sign",
            "the 0G account has no money left",
            "the 0G account has too little left for this sandbox; top it up or raise the limit, then bring the agent back online",
            "the 0G account service does not answer at the moment; try again later",
            "the account is closed",
            "the account's limit is reached",
            "the limit set for this wallet is reached",
            "this member's limit is reached",
            "this wallet has not allowed AgentDNA to order sandboxes from its 0G account, or that permission has ended; allow it again, then bring the agent back online",
            "this wallet has no 0G account; open one with it or bind it to yours, then bring the agent back online",
            "this wallet may not use sandboxes in its 0G account: the key has expired, is suspended or lacks the product",
            "the wallet that pays for this sandbox belongs to another 0G account now; reset the agent to run it on that one",
            "its payment has to be sorted out in the 0G account",
            "its sponsor has ended the sponsorship",
            "its sponsor's limit is reached",
            "the provider of this sandbox runs a version that is not approved, so the sandbox cannot be started there; reset the agent to move it to another provider",
            "stopped at the request of the 0G account that pays",
            "stopped by the provider",
            "the sandbox failed; start the agent again",
            "the sandbox failed while it started; start the agent again, or reset it to get a new sandbox",
            "this attestor has no sandbox broker",
            "workload attestation requires authenticated sandbox discovery",
            "the sandbox provider could not start the sandbox just now — start the agent again in a moment",
            "the sandbox provider has no room for another sandbox right now — stopping one of your running agents can make room, or try again later",
            "the sandbox provider has no room to start this sandbox right now, and its files are kept — stopping one of your running agents can make room, or start it again later",
            "the sandbox provider's disk is nearly full and it takes no new sandboxes right now — try again later",
            "the sandbox no longer exists or is broken — bring the agent online or reset it to create a new one",
            "the signed resume request was rejected before it was sent — refresh, then resume again with a fresh signature",
            "insufficient sandbox balance — run `deposit` (prepaid sandbox balance, NOT /topup which funds agent gas), then resume",
            "the signed resume request expired or was already used — resume again with a fresh signature",
        ];
        for sentence in sentences {
            assert_eq!(without_addresses(sentence), sentence, "{sentence}");
        }
    }

    #[test]
    fn no_field_of_a_public_row_names_a_host() {
        use crate::types::StageStatus;
        let at = chrono::Utc::now();
        let words = |what: &str| format!("{what}: no answer from https://10.1.2.3:8545/");
        let mut row = crate::mocks::deployment_fixture(Default::default());
        row.storage_stage = StageStatus::Failed {
            at,
            reason: words("storage"),
        };
        row.mint_stage = StageStatus::Failed {
            at,
            reason: words("mint"),
        };
        row.container_stage = StageStatus::Stopped {
            at,
            reason: words("container"),
        };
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
