//! Sandboxes paid from the owner's 0G account.
//!
//! An owner pays for an agent's sandbox in one of two ways: from a deposit
//! held at one sandbox provider (`sandbox::HttpSandbox`), or from a 0G account
//! through the sandbox broker, which places every order with a provider it
//! chooses. The broker is an app in TappRegistry, as this attestor and the
//! providers are; `Config::sandbox_broker` names it by app id and URL.
//!
//! The owner's signature decides the way. An envelope names whom it is meant
//! for (`canonical.provider`): the deposit provider's app signer, or the
//! broker's. The broker takes a request only from whoever signed its final
//! body, and this attestor still completes a create (seal id, boot ticket,
//! public ports). So it checks the owner's envelope itself and then orders
//! under its own app signer, `on_behalf_of` the wallet that signed. The owner
//! allowed that beforehand with one grant at the broker.
//!
//! A sandbox stays on the way it was created on ([`Placement`]): start, stop,
//! delete and lookup follow the sandbox, not the agent and not the setting.

use crate::attestor_tls::RelayError;
use crate::identity::SandboxServiceIdentity;
use crate::sandbox::SandboxGrant;
use crate::types::{SandboxCreateResponse, SandboxEnvelope, SandboxInfo, SealId};
use alloy::primitives::{Address, Bytes};
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

/// The broker as this node's tapp authenticated it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerIdentity {
    pub app_id: String,
    /// The broker's app signer. An owner's envelope for this way names it as
    /// `provider`, and so does every request this attestor signs.
    pub signer: Address,
    pub base_url: String,
    pub expires_at: i64,
}

/// What an agent costs on the account way now, as the offer route answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoursPriced {
    /// The lowest hourly price among the providers a create could go to. None
    /// when none of them names one that can be read.
    pub hourly_micros: Option<i64>,
    pub stopped_hourly_micros: Option<i64>,
    /// How many providers a create could go to.
    pub providers: usize,
}

/// A sandbox the broker placed with a provider.
#[derive(Clone, Debug)]
pub struct Placed {
    pub sandbox: SandboxCreateResponse,
    /// TappRegistry app id of the provider that runs it.
    pub provider_app_id: String,
    /// The public address of each public port as the provider names it, for
    /// example `https://8080-<id>.<domain>`, without a path.
    pub preview_urls: BTreeMap<u16, String>,
    /// The price locked for this sandbox for good, in millionths of a US
    /// dollar per hour. None when the answer names none or none that can be
    /// read.
    pub hourly_micros: Option<i64>,
    pub stopped_hourly_micros: Option<i64>,
}

/// One snapshot of a provider's entry in the broker's list. The prices are
/// None when the entry names none that can be read; such a snapshot stays in
/// the list, it just does not count as one with a price.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotOffer {
    pub name: String,
    pub image_hash: String,
    pub hourly_micros: Option<i64>,
    pub stopped_hourly_micros: Option<i64>,
}

/// An entry of the broker's public list, reduced to what this attestor reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub app_id: String,
    pub url: String,
    /// It takes new orders (`"state":"listed"`). The others still run what was
    /// ordered before.
    pub listed: bool,
    /// The provider's app signer as the broker resolved it. It only tells
    /// which app to look up for a signer: [`ProviderDirectory`] resolves that
    /// app itself.
    pub signer: Option<Address>,
    pub snapshots: Vec<SnapshotOffer>,
}

/// An open order this attestor placed for a payer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ordered {
    pub sandbox_id: String,
    /// The sandbox's label `0g-seal-id`. None when its provider did not
    /// answer the broker just now, or when the label is no seal id.
    pub seal_id: Option<SealId>,
    /// When the broker took the create on, by its clock. None from a broker
    /// that does not say it.
    pub ordered_at: Option<i64>,
}

/// What the broker says about the account of a wallet that allowed this
/// attestor to order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayerAccount {
    pub serve: bool,
    pub reason: String,
    pub left_micros: Option<i64>,
}

/// An answer of the broker that is no success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerError {
    pub op: &'static str,
    pub status: u16,
    /// `error` of the JSON answer (`no_grant`, `verdict`, `no_provider`, …),
    /// empty when the answer carries none.
    pub code: String,
    /// What the answer adds to its code: its `reason`, `action` or `field`.
    pub detail: String,
    /// Of a `no_provider`: how many providers its rules left out because the
    /// price they ask is higher than the one the payer signed.
    pub excluded_max_hourly: u64,
}

impl BrokerError {
    pub fn parse(op: &'static str, status: u16, body: &str) -> Self {
        let answer: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let text = |key: &str| {
            answer[key]
                .as_str()
                .map(|s| s.chars().take(200).collect::<String>())
        };
        let excluded_max_hourly = answer["excluded"]["max_hourly"].as_u64().unwrap_or(0);
        Self {
            op,
            status,
            code: text("error").unwrap_or_default(),
            detail: ["reason", "action", "field"]
                .into_iter()
                .find_map(text)
                .unwrap_or_default(),
            excluded_max_hourly,
        }
    }

    /// True when nothing more can come of this order at this price.
    pub fn price_has_risen(&self) -> bool {
        self.code == "no_provider" && self.excluded_max_hourly > 0
    }

    /// True when the same order can go through later: by itself, or once the
    /// owner has put money in, raised a limit or allowed this attestor again.
    pub fn is_transient(&self) -> bool {
        if self.price_has_risen() {
            return false;
        }
        match self.code.as_str() {
            "bad_request" | "provider_code_not_approved" => false,
            "verdict"
            | "insufficient_balance"
            | "no_grant"
            | "unknown_key"
            | "key_not_usable"
            | "key_unusable"
            | "no_provider"
            | "image_mismatch"
            | "size_mismatch"
            | "rate_mismatch" => true,
            // The broker hands the runtime's refusals on in its words, and the
            // runtime calls a lock it holds a 400.
            text => {
                matches!(self.status, 408 | 409 | 429)
                    || self.status >= 500
                    || self.status == 400 && text.to_lowercase().contains("in progress")
            }
        }
    }

    /// What the owner reads.
    pub fn sentence(&self) -> String {
        match self.code.as_str() {
            "verdict" => format!(
                "the 0G account does not pay for this sandbox: {}",
                reason_in_words(&self.detail)
            ),
            "insufficient_balance" => "the 0G account has too little left for this sandbox; top it up or raise the limit, then bring the agent back online".into(),
            "no_grant" => "this wallet has not allowed AgentDNA to order sandboxes from its 0G account, or that permission has ended; allow it again, then bring the agent back online".into(),
            "grantee_not_allowed" => "the sandbox broker takes no requests from AgentDNA at the moment; try again later".into(),
            "payer_moved" => "the wallet that pays for this sandbox belongs to another 0G account now; reset the agent to run it on that one".into(),
            "unknown_key" => "this wallet has no 0G account; open one with it or bind it to yours, then bring the agent back online".into(),
            "key_not_usable" | "key_unusable" => "this wallet may not use sandboxes in its 0G account: the key has expired, is suspended or lacks the product".into(),
            "no_provider" => {
                if self.price_has_risen() {
                    "the price has risen above the highest you signed for; look at it again and sign".into()
                } else {
                    "no sandbox provider offers what this agent needs at the moment; try again later".into()
                }
            }
            "create_failed" => "no sandbox provider could take the agent just now, and nothing was bought; try again later".into(),
            "image_mismatch" | "size_mismatch" | "rate_mismatch" => "the sandbox provider changed its offer while the sandbox was created; try again".into(),
            "create_unanswered" => "the sandbox provider did not answer in time; a sandbox that still comes up is deleted; try again in a few minutes".into(),
            "provider_code_not_approved" => "the provider of this sandbox runs a version that is not approved, so the sandbox cannot be started there; reset the agent to move it to another provider".into(),
            "account_unavailable" => "the 0G account service does not answer at the moment; try again later".into(),
            "registry_unavailable" => "the sandbox broker cannot look up its providers at the moment; try again later".into(),
            "stopped_since" => "the sandbox was stopped while this start was on its way; start it again if it should run".into(),
            "start_under_way" => "another start of this sandbox is still under way; try again in a moment".into(),
            "bad_request" => format!("the sandbox broker does not accept this request ({})", self.detail),
            _ if self.is_transient() => "the sandbox broker or its provider cannot do this at the moment; try again later".into(),
            _ => format!("the sandbox broker refused this ({} {})", self.status, self.code),
        }
    }
}

/// What a pass writes as the reason of a sandbox the broker stopped: None
/// when the answer names nothing (then "stopped by the provider" stays). The
/// words are the same as those of a verdict; `stop_asked` — the payer pressed
/// Stop on the broker's own page — has its own; an unknown word stands as it
/// read, at most 60 characters.
pub fn stop_reason_in_words(stop_reason: Option<&str>) -> Option<String> {
    stop_reason.map(|reason| match reason {
        "stop_asked" => "stopped at the request of the 0G account that pays".to_string(),
        other => format!(
            "stopped by the provider: {}",
            reason_in_words(other)
                .chars()
                .take(60)
                .collect::<String>()
        ),
    })
}

fn reason_in_words(reason: &str) -> &str {
    match reason {
        "closed" => "the account is closed",
        "sponsor_ending" => "its sponsor has ended the sponsorship",
        "sponsor_cap" => "its sponsor's limit is reached",
        "pay_conflict" => "its payment has to be sorted out in the 0G account",
        "no_funds" => "the 0G account has no money left",
        "account_budget" => "the account's limit is reached",
        "principal_budget" => "this member's limit is reached",
        "key_budget" => "the limit set for this wallet is reached",
        "" => "it gave no reason",
        other => other,
    }
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sandbox broker {}: {} {} {}",
            self.op, self.status, self.code, self.detail
        )
    }
}

impl std::error::Error for BrokerError {}

/// A call of this attestor to the broker that got no answer, while the
/// broker itself answered `GET /healthz`: its provider was slow or gone.
/// The order may have been taken on all the same, so nothing may say that
/// nothing happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoAnswer {
    pub op: &'static str,
}

pub const NO_ANSWER: &str = "the sandbox broker or its provider did not answer in time";

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{NO_ANSWER}")
    }
}

impl std::error::Error for NoAnswer {}

/// On an error of a create: the request never left, so nothing was made. It
/// reads as the error it stands for, which can still be asked for by its type.
#[derive(Debug)]
pub struct NeverLeft(String);

impl std::fmt::Display for NeverLeft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn never_left(error: anyhow::Error) -> anyhow::Error {
    let words = error.to_string();
    error.context(NeverLeft(words))
}

/// On an error of a call, or of a look at the list: the broker itself cannot
/// be had now. It reads as the error it stands for, which can still be asked
/// for by its type.
#[derive(Debug)]
pub struct BrokerAway(String);

impl std::fmt::Display for BrokerAway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn away(error: anyhow::Error) -> anyhow::Error {
    let words = error.to_string();
    error.context(BrokerAway(words))
}

/// The sandbox broker's routes that this attestor uses, each signed by its app
/// signer. A refusal is a [`BrokerError`]; every other failure (no answer, an
/// unreadable one, the broker cannot be authenticated now) is a plain error.
#[async_trait]
pub trait BrokerApi: Send + Sync {
    async fn identity(&self) -> anyhow::Result<BrokerIdentity>;

    /// For what only ends or reads something: the identity, or the one that
    /// was verified last while nobody can verify the broker. That one is past
    /// its `expires_at`. `stop`, `delete`, `get` and `ordered_for` go by it.
    async fn known_identity(&self) -> anyhow::Result<BrokerIdentity> {
        self.identity().await
    }

    /// `POST /api/sandbox?on_behalf_of=<payer>` with `body` as it stands. A
    /// create whose answer was lost may still have placed an order.
    async fn create(
        &self,
        seal_id: SealId,
        payer: Address,
        body: &serde_json::Value,
    ) -> anyhow::Result<Placed>;

    async fn start(&self, sandbox_id: &str) -> anyhow::Result<()>;
    async fn stop(&self, sandbox_id: &str) -> anyhow::Result<()>;

    /// Success also when the sandbox is gone or its delete is under way.
    async fn delete(&self, sandbox_id: &str) -> anyhow::Result<()>;

    /// None: the broker has no such open order of this attestor.
    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>>;

    /// `GET /api/sandbox?on_behalf_of=<payer>`.
    async fn ordered_for(&self, payer: Address) -> anyhow::Result<Vec<Ordered>>;

    /// `GET /v1/account?on_behalf_of=<payer>`.
    async fn payer_account(&self, payer: Address) -> anyhow::Result<PayerAccount>;

    /// The grant `owner` gave this attestor. None: there is none, or it ended.
    async fn grant(&self, owner: Address) -> anyhow::Result<Option<SandboxGrant>>;

    /// Hands the owner's own signed grant or revocation on, and the broker's
    /// answer back.
    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        revoke: bool,
    ) -> anyhow::Result<(u16, String)>;

    /// Hands a wallet's own signed question about its 0G account on
    /// (`GET /v1/account`), and the broker's answer back.
    async fn relay_account(&self, envelope: &SandboxEnvelope) -> anyhow::Result<(u16, String)>;

    /// `GET /v1/listings`: the providers the broker places orders with.
    async fn offers(&self) -> anyhow::Result<Vec<Offer>>;
}

/// The providers the broker places orders with, authenticated by this node.
#[async_trait]
pub trait ProviderDirectory: Send + Sync {
    /// The app instance of `app_id` and the app signer its certificates carry,
    /// from this node's tapp and TappRegistry. The broker is not asked.
    async fn issuer(&self, app_id: &str) -> anyhow::Result<SandboxServiceIdentity>;

    /// The latest statement of this attestor's TLS pins that `provider` signed.
    async fn attestor_tls_statement(&self, provider: Address) -> Result<Bytes, RelayError>;

    /// Ok while the containers at `app_id` can report to this attestor: that
    /// provider serves, right now, a statement the relay would hand out. Asks
    /// it every time (`crate::attestor_tls::check_source`).
    async fn check_reports(&self, app_id: &str) -> anyhow::Result<()>;

    /// The listed providers whose containers could report to this attestor
    /// ([`Self::check_reports`]) within the last minutes. A create names them
    /// to the broker, which would place the agent where it can never start.
    /// While nobody is known to be ready it waits for the first to answer.
    async fn ready(&self) -> anyhow::Result<Vec<String>>;

    /// Checks the listed providers ahead, so that [`Self::ready`] has nobody
    /// to wait for. [`keep_checked`] asks for it.
    async fn check_listed(&self);

    /// The listed offers of the list this attestor holds (at most ten seconds
    /// old), reduced to the apps that are known to be ready. It asks no
    /// provider and never waits for one; while no listed provider has been
    /// checked at all, all listed ones count.
    async fn offers_now(&self) -> anyhow::Result<Vec<Offer>>;
}

/// Has the listed providers checked from a program's start on and once a
/// minute, so that no create and no price is the first to ask for them.
pub async fn keep_checked(providers: Arc<dyn ProviderDirectory>) {
    loop {
        providers.check_listed().await;
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

/// The 0G account way of a deployment, shared by api and worker.
#[derive(Clone)]
pub struct AccountWay {
    pub broker: Arc<dyn BrokerApi>,
    pub providers: Arc<dyn ProviderDirectory>,
}

/// Where a sandbox bought from a 0G account runs. A sandbox without a row was
/// bought from a deposit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub sandbox_id: String,
    /// The broker that placed it. Another one does not know the sandbox and
    /// would call it gone.
    pub broker_app_id: String,
    pub seal_id: SealId,
    pub payer: Address,
    pub provider_app_id: String,
    pub preview_urls: BTreeMap<u16, String>,
    /// The price locked for this sandbox for good, in millionths of a US
    /// dollar per hour. A row written before this was known is null, never 0.
    pub hourly_micros: Option<i64>,
    pub stopped_hourly_micros: Option<i64>,
}

#[async_trait]
pub trait PlacementRepo: Send + Sync {
    /// Kept for good: a delete that is repeated months later still has to go
    /// the way the sandbox was bought on.
    async fn record(&self, placement: &Placement) -> anyhow::Result<()>;
    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>>;
    /// One query for a whole list; an id without a row is left out.
    async fn get_many(&self, sandbox_ids: &[String]) -> anyhow::Result<HashMap<String, Placement>>;
}

#[derive(Default)]
pub struct InMemoryPlacementRepo {
    rows: Mutex<HashMap<String, Placement>>,
}

pub fn in_memory_placements() -> Arc<InMemoryPlacementRepo> {
    Arc::new(InMemoryPlacementRepo::default())
}

#[async_trait]
impl PlacementRepo for InMemoryPlacementRepo {
    async fn record(&self, placement: &Placement) -> anyhow::Result<()> {
        anyhow::ensure!(
            !placement.sandbox_id.is_empty(),
            "placement without a sandbox"
        );
        let mut rows = self.rows.lock().unwrap();
        if let Some(stored) = rows.get(&placement.sandbox_id) {
            anyhow::ensure!(stored == placement, "a sandbox cannot change its placement");
            return Ok(());
        }
        rows.insert(placement.sandbox_id.clone(), placement.clone());
        Ok(())
    }

    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
        Ok(self.rows.lock().unwrap().get(sandbox_id).cloned())
    }

    async fn get_many(&self, sandbox_ids: &[String]) -> anyhow::Result<HashMap<String, Placement>> {
        let rows = self.rows.lock().unwrap();
        Ok(sandbox_ids
            .iter()
            .filter_map(|id| rows.get(id).map(|p| (id.clone(), p.clone())))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(status: u16, body: &str) -> BrokerError {
        BrokerError::parse("create", status, body)
    }

    #[test]
    fn an_answer_that_is_no_success_keeps_its_code_and_what_it_adds() {
        let e = refused(403, r#"{"error":"verdict","reason":"no_funds"}"#);
        assert_eq!(
            (e.code.as_str(), e.detail.as_str()),
            ("verdict", "no_funds")
        );
        let e = refused(403, r#"{"error":"no_grant","action":"create"}"#);
        assert_eq!((e.code.as_str(), e.detail.as_str()), ("no_grant", "create"));
        let e = refused(400, r#"{"error":"bad_request","field":"regions"}"#);
        assert_eq!(
            (e.code.as_str(), e.detail.as_str()),
            ("bad_request", "regions")
        );
        for body in ["", "<html>", "[]", "null", r#"{"error":7}"#] {
            let e = refused(502, body);
            assert_eq!((e.code.as_str(), e.detail.as_str()), ("", ""), "{body}");
        }
        let long = format!(r#"{{"error":"{}"}}"#, "x".repeat(5000));
        assert_eq!(refused(500, &long).code.len(), 200);
    }

    #[test]
    fn what_the_owner_can_put_right_may_be_tried_again_and_a_wrong_request_not() {
        for code in [
            "verdict",
            "insufficient_balance",
            "no_grant",
            "unknown_key",
            "key_not_usable",
            "no_provider",
            "image_mismatch",
            "Sandbox state change in progress",
        ] {
            assert!(
                refused(
                    if code.contains(' ') { 400 } else { 403 },
                    &format!(r#"{{"error":"{code}"}}"#)
                )
                .is_transient(),
                "{code}"
            );
        }
        assert!(!refused(400, r#"{"error":"bad_request","field":"regions"}"#).is_transient());
        assert!(!refused(401, r#"{"error":"bad_signature"}"#).is_transient());
        assert!(!refused(403, r#"{"error":"provider_code_not_approved"}"#).is_transient());
        assert!(!refused(403, r#"{"error":"a check in progress"}"#).is_transient());
        for status in [408, 409, 429, 500, 502, 503, 504] {
            assert!(refused(status, "").is_transient(), "{status}");
        }
    }

    #[test]
    fn only_a_missing_permission_asks_the_owner_for_one() {
        let said = |code: &str| refused(403, &format!(r#"{{"error":"{code}"}}"#)).sentence();
        assert!(said("no_grant").contains("allow it again"));
        for code in ["grantee_not_allowed", "payer_moved", "unknown_key"] {
            let said = said(code);
            assert!(!said.contains("allow"), "{said}");
            assert!(!said.contains("permission"), "{said}");
            assert!(!said.contains("refused this"), "words of its own: {said}");
        }
        for code in ["grantee_not_allowed", "payer_moved"] {
            let refusal = refused(403, &format!(r#"{{"error":"{code}"}}"#));
            assert!(!refusal.is_transient(), "{code}: a repeat changes nothing");
        }
    }

    #[test]
    fn refusals_of_the_moment_have_words_of_their_own() {
        for (status, code, words) in [
            (
                409,
                "stopped_since",
                "the sandbox was stopped while this start was on its way; start it again if it should run",
            ),
            (
                409,
                "start_under_way",
                "another start of this sandbox is still under way; try again in a moment",
            ),
            (
                503,
                "registry_unavailable",
                "the sandbox broker cannot look up its providers at the moment; try again later",
            ),
            (
                503,
                "create_failed",
                "no sandbox provider could take the agent just now, and nothing was bought; try again later",
            ),
        ] {
            let refusal = refused(status, &format!(r#"{{"error":"{code}"}}"#));
            assert_eq!(refusal.sentence(), words);
            assert!(refusal.is_transient(), "{code}");
        }
    }

    #[test]
    fn no_sentence_sends_the_owner_to_the_deposit() {
        let mut answers = vec![refused(500, ""), refused(418, ""), refused(400, "{}")];
        for reason in [
            "closed",
            "sponsor_ending",
            "sponsor_cap",
            "pay_conflict",
            "no_funds",
            "account_budget",
            "principal_budget",
            "key_budget",
            "",
        ] {
            answers.push(refused(
                403,
                &format!(r#"{{"error":"verdict","reason":"{reason}"}}"#),
            ));
        }
        for code in [
            "insufficient_balance",
            "no_grant",
            "unknown_key",
            "key_not_usable",
            "key_unusable",
            "no_provider",
            "image_mismatch",
            "size_mismatch",
            "rate_mismatch",
            "create_unanswered",
            "provider_code_not_approved",
            "account_unavailable",
            "grantee_not_allowed",
            "payer_moved",
            "bad_request",
            "not_found",
        ] {
            answers.push(refused(409, &format!(r#"{{"error":"{code}"}}"#)));
        }
        for answer in answers {
            let sentence = answer.sentence();
            assert!(!sentence.to_lowercase().contains("deposit"), "{sentence}");
            assert!(
                !sentence.contains('_') || answer.code == "not_found",
                "{sentence}"
            );
        }
    }

    #[tokio::test]
    async fn a_placement_is_written_once_and_never_changes() {
        let repo = in_memory_placements();
        let placement = Placement {
            sandbox_id: "sb-1".into(),
            broker_app_id: "broker-app".into(),
            seal_id: SealId::from([7; 32]),
            payer: Address::repeat_byte(1),
            provider_app_id: "provider-app".into(),
            preview_urls: BTreeMap::from([(8080, "https://8080-sb-1.provider.test".into())]),
            hourly_micros: Some(10800),
            stopped_hourly_micros: Some(200),
        };
        repo.record(&placement).await.unwrap();
        repo.record(&placement).await.unwrap();
        let moved = Placement {
            provider_app_id: "another-app".into(),
            ..placement.clone()
        };
        assert!(repo.record(&moved).await.is_err());
        let nameless = Placement {
            sandbox_id: String::new(),
            ..placement.clone()
        };
        assert!(repo.record(&nameless).await.is_err());
        let repriced = Placement {
            hourly_micros: Some(40000),
            ..placement.clone()
        };
        assert!(repo.record(&repriced).await.is_err());
        assert_eq!(repo.get("sb-1").await.unwrap(), Some(placement.clone()));
        assert_eq!(repo.get("sb-2").await.unwrap(), None);
        let many = repo
            .get_many(&["sb-2".into(), "sb-1".into()])
            .await
            .unwrap();
        assert_eq!(many, HashMap::from([("sb-1".to_string(), placement)]));
    }

    #[tokio::test]
    async fn a_row_written_before_the_price_was_kept_reads_back_never_0() {
        let repo = in_memory_placements();
        let written_before = Placement {
            sandbox_id: "sb-1".into(),
            broker_app_id: "broker-app".into(),
            seal_id: SealId::from([7; 32]),
            payer: Address::repeat_byte(1),
            provider_app_id: "provider-app".into(),
            preview_urls: BTreeMap::new(),
            hourly_micros: None,
            stopped_hourly_micros: None,
        };
        repo.record(&written_before).await.unwrap();
        let read_again = repo.get("sb-1").await.unwrap().unwrap();
        assert_eq!(read_again, written_before);
        repo.record(&read_again).await.unwrap();
        assert_eq!(
            repo.get("sb-1").await.unwrap(),
            Some(written_before),
            "its row does not change: never a 0 where it was null"
        );
    }


    #[test]
    fn the_stopped_reason_names_its_words_in_both_sentences() {
        for (reason, said) in [
            ("no_funds", "stopped by the provider: the 0G account has no money left"),
            (
                "account_budget",
                "stopped by the provider: the account's limit is reached",
            ),
            (
                "key_budget",
                "stopped by the provider: the limit set for this wallet is reached",
            ),
            (
                "principal_budget",
                "stopped by the provider: this member's limit is reached",
            ),
            (
                "sponsor_cap",
                "stopped by the provider: its sponsor's limit is reached",
            ),
            (
                "sponsor_ending",
                "stopped by the provider: its sponsor has ended the sponsorship",
            ),
            (
                "pay_conflict",
                "stopped by the provider: its payment has to be sorted out in the 0G account",
            ),
            ("closed", "stopped by the provider: the account is closed"),
            ("strange_word", "stopped by the provider: strange_word"),
        ] {
            assert_eq!(
                stop_reason_in_words(Some(reason)).as_deref(),
                Some(said),
                "{reason}"
            );
        }
        assert_eq!(
            stop_reason_in_words(Some("stop_asked")).as_deref(),
            Some("stopped at the request of the 0G account that pays")
        );
        assert_eq!(stop_reason_in_words(None), None);
        let long = "x".repeat(100);
        assert_eq!(
            stop_reason_in_words(Some(&long)),
            Some(format!("stopped by the provider: {}", "x".repeat(60)))
        );
    }

    #[test]
    fn a_no_provider_that_left_providers_out_over_the_signed_price_is_not_transient() {
        let risen = refused(
            409,
            r#"{"error":"no_provider","excluded":{"not_listed":0,"sealed":0,"sealed_only":0,"regions":0,"providers":1,"max_rate":0,"snapshot":0,"max_hourly":2}}"#,
        );
        assert_eq!(risen.excluded_max_hourly, 2);
        assert!(risen.price_has_risen());
        assert!(!risen.is_transient());
        assert_eq!(
            risen.sentence(),
            "the price has risen above the highest you signed for; look at it again and sign"
        );
        let not_the_price = refused(
            409,
            r#"{"error":"no_provider","excluded":{"max_hourly":0,"snapshot":1}}"#,
        );
        assert!(!not_the_price.price_has_risen());
        assert!(not_the_price.is_transient());
        assert_eq!(
            not_the_price.sentence(),
            "no sandbox provider offers what this agent needs at the moment; try again later"
        );
    }
}
