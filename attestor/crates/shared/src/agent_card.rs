//! AgentCard JSON assembly — the off-chain document that `tokenURI`
//! ultimately points at.
//!
//! Conforms simultaneously to ERC-721 Metadata JSON Schema (for NFT
//! marketplaces) and ERC-8004 / Google A2A AgentCard shape (for agent
//! discovery). No public `skills` field — skills live in the encrypted
//! iData. No framework.version at the card level either — version refers
//! to the *AgentCard schema* version, not the runtime framework.

use crate::avatar;
use crate::types::{AgentId, SealId};
use alloy::primitives::Address;
use serde_json::{json, Value};

pub const AGENT_CARD_SCHEMA_VERSION: &str = "1.0.0";

pub fn card_key(prefix: &str, seal_id: SealId) -> String {
    format!("{}/{}/card.json", prefix.trim_end_matches('/'), hex::encode(seal_id.as_slice()))
}

pub fn is_the_attestors_card(uri: &str, seal_id: SealId) -> bool {
    uri.ends_with(&card_key("", seal_id))
}

/// All inputs `build_agent_card` needs. Grouped in a struct so callers
/// (worker post-mint, potentially api dry-run) don't drift on argument
/// order as the field set grows.
pub struct AgentCardInputs<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub image: Option<&'a str>,

    // Chain identity
    pub agent_id: Option<AgentId>,
    pub agent_seal_addr: Address,
    pub chain_id: u64,
    /// Seeds the deterministic pixel-art avatar when `image` is None.
    pub seal_id: &'a [u8; 32],

    // Sandbox endpoint — feeds AgentCard.url
    pub sandbox_id: &'a str,
    /// "host:port" SocketAddr-shaped string — split at `:` to fill nip.io
    /// subdomain + URL port independently.
    pub sandbox_proxy_addr: &'a str,
    /// Public service entry the agent exposes — what gets published on
    /// chain via `tokenURI`.
    pub agent_serve_port: u16,
    pub agent_serve_path: &'a str,
    /// The placement's preview addresses of the account way, when the
    /// sandbox was bought through the broker; None on the deposit way.
    pub preview_urls: Option<std::collections::BTreeMap<u16, String>>,
}

pub fn build_agent_card(i: AgentCardInputs<'_>) -> Value {
    let image = i
        .image
        .map(str::to_string)
        .unwrap_or_else(|| avatar::seed_to_data_url(i.seal_id));

    // ── attributes: universal species tag ───────────────────────────────
    // Framework-specific facets used to come from the AgentProfile system;
    // that moved into the sealed adapters when attestor went
    // framework-agnostic. The card stays neutral.
    let attributes: Vec<Value> = vec![json!({
        "trait_type": "species",
        "value":      "agent",
    })];

    // ── url: http://{cp}-{sid}.{host}.nip.io:{port}{path} ───────────────
    // Empty when the agent has no running sandbox yet — identity (mint +
    // card + setAgentURI) is written independently of the runtime, so a
    // freshly-minted-but-not-yet-running agent has a card with no endpoint.
    // The runtime track fills it in (refresh_agent_card_url, OSS-only, no
    // chain write) once a sandbox exists.
    let url = if i.sandbox_id.is_empty() {
        String::new()
    } else {
        public_url(
            i.sandbox_proxy_addr,
            i.preview_urls.as_ref(),
            i.sandbox_id,
            i.agent_serve_port,
            i.agent_serve_path,
        )
    };

    // ── registrations: [{ agentId, chainId, agentAddress }] ─────────────
    // alloy `Address` Display renders the EIP-55 checksummed "0x..." form.
    let registrations: Vec<Value> = i
        .agent_id
        .iter()
        .map(|agent_id| {
            json!({
                "agentId":      agent_id.to_string(),
                "chainId":      i.chain_id,
                "agentAddress": i.agent_seal_addr.to_string(),
            })
        })
        .collect();

    json!({
        // ── ERC-721 Metadata JSON Schema ──
        "name":        i.name,
        "description": i.description,
        "image":       image,
        "attributes":  attributes,

        // ── ERC-8004 / A2A AgentCard ──
        "url":           url,
        "version":       AGENT_CARD_SCHEMA_VERSION,
        "capabilities":  default_capabilities(),
        "registrations": registrations,
        "trustModels":   json!(["tee-attestation"]),
    })
}

/// `AgentCard.capabilities` — the three canonical A2A booleans, same for
/// every agent this attestor mints. Per-framework capability flags belong
/// to the framework's own surface (services manifest via /hello), not the
/// minted card.
fn default_capabilities() -> Value {
    json!({
        "streaming": true,
        "pushNotifications": false,
        "stateTransitionHistory": false,
    })
}

/// Construct the subdomain-routed proxy URL: `{port}-{sandbox_id}` is
/// prepended as a subdomain to whatever host the proxy is advertised under.
/// We do NOT hard-code a wildcard-DNS suffix — the caller supplies the full
/// base host via `sandbox_proxy_addr`. The scheme is inferred from whether a
/// port is present:
///   - `host:port` → `http://{port}-{sid}.{host}:{port}{path}`
///     (dev / IP behind a plain-HTTP proxy, e.g. `sandbox.example:4000`)
///   - bare `host` → `https://{port}-{sid}.{host}{path}`
///     (a real domain fronted by TLS on 443, e.g. `art.0g.ai`)
///
/// The bare-host → https rule keeps the on-chain AgentCard.url canonical:
/// without it a TLS domain would be written as `http://…:80` and only "work"
/// via an HTTP→HTTPS redirect, leaving the wrong scheme on chain.
pub fn build_agent_url(
    sandbox_proxy_addr: &str,
    sandbox_id: &str,
    container_port: u16,
    path: &str,
) -> String {
    match sandbox_proxy_addr.rsplit_once(':') {
        Some((host, port)) => {
            format!("http://{container_port}-{sandbox_id}.{host}:{port}{path}")
        }
        None => format!("https://{container_port}-{sandbox_id}.{sandbox_proxy_addr}{path}"),
    }
}

/// The public address of a sandbox for one port and a path: the preview
/// address its placement names, or — on the deposit way — from
/// `ATTESTOR_SANDBOX_PROXY_ADDR`, as today. Without an address for the
/// port: empty, as for an agent without a sandbox.
pub fn public_url(
    sandbox_proxy_addr: &str,
    preview_urls: Option<&std::collections::BTreeMap<u16, String>>,
    sandbox_id: &str,
    container_port: u16,
    path: &str,
) -> String {
    if let Some(preview_urls) = preview_urls {
        return match preview_urls.get(&container_port) {
            Some(base) => format!("{}{}", base.trim_end_matches('/'), path),
            None => String::new(),
        };
    }
    build_agent_url(sandbox_proxy_addr, sandbox_id, container_port, path)
}

/// The sealed proxy's `/healthz` URL for a sandbox — same subdomain routing
/// as the agent's serve URL. Used by the worker's reconcile sweep to confirm
/// a stale-heartbeat agent is genuinely down before reaping its sandbox.
pub fn build_healthz_url(
    sandbox_proxy_addr: &str,
    preview_urls: Option<&std::collections::BTreeMap<u16, String>>,
    sandbox_id: &str,
    agent_serve_port: u16,
) -> String {
    public_url(
        sandbox_proxy_addr,
        preview_urls,
        sandbox_id,
        agent_serve_port,
        "/healthz",
    )
}

/// GET `healthz_url` with a short timeout. Returns true ONLY on a 2xx
/// response; any failure (connection refused, timeout, non-2xx) → false.
/// Callers pair this with a stale heartbeat: only when BOTH the agent has
/// gone silent past the sweep window AND `/healthz` is unreachable is it
/// treated as dead — two independent signals guard against false positives
/// (e.g. a healthy agent whose outbound heartbeat path is briefly broken).
pub async fn agent_is_healthy(healthz_url: &str) -> bool {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    matches!(client.get(healthz_url).send().await, Ok(r) if r.status().is_success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::U256;

    #[test]
    fn a_placed_sandbox_serves_at_its_preview_address() {
        let urls = std::collections::BTreeMap::from([(
            8080u16,
            "https://8080-sb-1.provider.test".to_string(),
        )]);
        assert_eq!(
            public_url(
                "proxy.example.com:4000",
                Some(&urls),
                "sb-1",
                8080,
                "/hello",
            ),
            "https://8080-sb-1.provider.test/hello"
        );
        assert_eq!(
            public_url("proxy.example.com:4000", Some(&urls), "sb-1", 3000, "/x"),
            "",
            "a port the placement names no address for has none"
        );
        assert_eq!(
            public_url("proxy.example.com:4000", None, "sb-1", 8080, "/hello"),
            "http://8080-sb-1.proxy.example.com:4000/hello"
        );
        let slashed = std::collections::BTreeMap::from([(
            8080u16,
            "https://8080-sb-1.provider.test/".to_string(),
        )]);
        assert_eq!(
            public_url("h", Some(&slashed), "sb-1", 8080, "/hello"),
            "https://8080-sb-1.provider.test/hello"
        );
    }

    #[test]
    fn url_template_substitutes_all_parts() {
        // Caller supplies the full base host (including wildcard-DNS
        // suffix if any). Here: nip.io form of an IP + port 4000.
        let url = build_agent_url(
            "sandbox.example:4000",
            "8aba43ad-d34f-4a5f-8937-316c2a2bdc23",
            8080,
            "/hello",
        );
        assert_eq!(
            url,
            "http://8080-8aba43ad-d34f-4a5f-8937-316c2a2bdc23.sandbox.example:4000/hello"
        );
    }

    #[test]
    fn url_template_accepts_real_domain() {
        let url = build_agent_url("proxy.example.com:4000", "sb-1", 8080, "/result");
        assert_eq!(url, "http://8080-sb-1.proxy.example.com:4000/result");
    }

    #[test]
    fn url_template_bare_host_is_https() {
        // A bare host (no port) is a real domain fronted by TLS → https on
        // 443, no explicit port. Keeps the on-chain URL canonical instead of
        // an http://…:80 that only works via a redirect.
        let url = build_agent_url("art.0g.ai", "sb", 8080, "/hello");
        assert_eq!(url, "https://8080-sb.art.0g.ai/hello");
    }

    #[test]
    fn agent_card_emits_empty_url_when_sandbox_id_empty() {
        // Identity is written independently of the runtime: a minted agent
        // with no sandbox yet gets a card with an empty `url` (filled later
        // by refresh_agent_card_url). The identity fields must still be
        // fully populated.
        let seal_addr = Address::from_slice(&[0x42u8; 20]);
        let seed = [9u8; 32];
        let card = build_agent_card(AgentCardInputs {
            preview_urls: None,
            name: "Sage",
            description: "DeFi helper",
            image: None,
            agent_id: Some(U256::from(9u64)),
            agent_seal_addr: seal_addr,
            chain_id: 16602,
            seal_id: &seed,
            sandbox_id: "", // no running sandbox
            sandbox_proxy_addr: "sandbox.example:4000",
            agent_serve_port: 8080,
            agent_serve_path: "/hello",
        });
        assert_eq!(
            card["url"].as_str(),
            Some(""),
            "url must be empty with no sandbox"
        );
        // Identity fields intact.
        assert_eq!(card["name"].as_str(), Some("Sage"));
        assert_eq!(card["registrations"][0]["agentId"].as_str(), Some("9"));
        assert_eq!(
            card["registrations"][0]["agentAddress"].as_str(),
            Some(seal_addr.to_string().as_str())
        );
    }

    #[test]
    fn agent_card_carries_both_erc721_and_8004_fields() {
        let seal_addr = Address::from_slice(&[0x42u8; 20]);
        let seed = [7u8; 32];
        let inputs = AgentCardInputs {
            name: "Sage",
            description: "DeFi helper",
            image: None,
            agent_id: Some(U256::from(7u64)),
            agent_seal_addr: seal_addr,
            chain_id: 16602,
            seal_id: &seed,
            sandbox_id: "sb-123",
            sandbox_proxy_addr: "sandbox.example:4000",
            agent_serve_port: 8080,
            agent_serve_path: "/hello",
            preview_urls: None,
        };
        let card = build_agent_card(inputs);

        // ERC-721 fields
        assert_eq!(card["name"], "Sage");
        assert_eq!(card["description"], "DeFi helper");
        let img = card["image"].as_str().unwrap();
        assert!(
            img.starts_with("data:image/svg+xml;base64,"),
            "image falls back to deterministic avatar: {img}"
        );
        assert_eq!(card["attributes"][0]["trait_type"], "species");
        assert_eq!(card["attributes"][0]["value"], "agent");

        // ERC-8004 fields
        assert_eq!(card["url"], "http://8080-sb-123.sandbox.example:4000/hello");
        assert_eq!(card["version"], AGENT_CARD_SCHEMA_VERSION);
        assert_eq!(card["capabilities"]["streaming"], true);
        assert_eq!(card["registrations"][0]["agentId"], "7");
        assert_eq!(card["registrations"][0]["chainId"], 16602);
        assert!(card["registrations"][0]["agentAddress"]
            .as_str()
            .unwrap()
            .starts_with("0x"));
        assert_eq!(card["trustModels"][0], "tee-attestation");

        // No public skills
        assert!(card.get("skills").is_none());
    }

    #[test]
    fn user_image_overrides_avatar_default() {
        let seed = [0u8; 32];
        let inputs = AgentCardInputs {
            name: "A",
            description: "B",
            image: Some("https://my.custom.logo/png"),
            agent_id: Some(U256::from(1u64)),
            agent_seal_addr: Address::ZERO,
            chain_id: 1,
            seal_id: &seed,
            sandbox_id: "x",
            sandbox_proxy_addr: "h:1",
            agent_serve_port: 1,
            agent_serve_path: "/",
            preview_urls: None,
        };
        let card = build_agent_card(inputs);
        assert_eq!(card["image"], "https://my.custom.logo/png");
    }
}
