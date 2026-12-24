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
}
