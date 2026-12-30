use crate::broker::{
    away, never_left, BrokerApi, BrokerError, BrokerIdentity, Offer, Ordered, PayerAccount, Placed,
};
use crate::identity::{BrokerAuthenticator, CachedAuth, BROKER_SILENT};
use crate::retry::RetryPolicy;
use crate::sandbox::{created_container_pubkey, AdminSigner, SandboxGrant};
use crate::types::{SandboxCreateResponse, SandboxEnvelope, SandboxInfo, SealId};
use alloy::primitives::Address;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub struct BrokerLimits {
    pub connect: Duration,
    pub create: Duration,
    pub lifecycle: Duration,
    pub other: Duration,
    pub body_limit: usize,
    pub relay_limit: usize,
}

impl Default for BrokerLimits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            create: Duration::from_secs(180),
            lifecycle: Duration::from_secs(75),
            other: Duration::from_secs(20),
            body_limit: 4 * 1024 * 1024,
            relay_limit: 64 * 1024,
        }
    }
}

/// The calls that go by the broker's last identity while it cannot be verified.
const ENDS_OR_READS: [&str; 4] = ["stop", "delete", "get", "ordered_for"];

pub struct HttpBroker {
    auth: Arc<BrokerAuthenticator>,
    signer: AdminSigner,
    limits: BrokerLimits,
    https_only: bool,
}

fn retryable(error: &anyhow::Error, policy: RetryPolicy) -> bool {
    let Some(error) = error.downcast_ref::<reqwest::Error>() else {
        return false;
    };
    match policy {
        RetryPolicy::Strict => error.is_connect(),
        RetryPolicy::Idempotent => error.is_connect() || error.is_timeout() || error.is_request(),
    }
}

fn backoff(attempt: u32) -> Duration {
    match attempt {
        1 => Duration::from_millis(200),
        _ => Duration::from_millis(800),
    }
}

/// Up to three attempts within one `limit`. Another one starts only when it
/// has a second left after its pause; until then the last answer stands.
async fn send_with_retry(
    policy: RetryPolicy,
    limit: Duration,
    mut attempt: impl FnMut(
        Duration,
    )
        -> futures::future::BoxFuture<'static, anyhow::Result<reqwest::Response>>,
) -> anyhow::Result<reqwest::Response> {
    let started = std::time::Instant::now();
    let mut n = 1;
    loop {
        let result = attempt(limit.saturating_sub(started.elapsed())).await;
        let worth_another = match &result {
            Ok(_) => false,
            Err(error) => retryable(error, policy),
        };
        let pause = backoff(n);
        let left = limit.saturating_sub(started.elapsed());
        if !worth_another || n == 3 || left < pause + Duration::from_secs(1) {
            return result;
        }
        tokio::time::sleep(pause).await;
        n += 1;
    }
}

impl HttpBroker {
    pub fn new(
        auth: Arc<BrokerAuthenticator>,
        signer: AdminSigner,
        limits: BrokerLimits,
        https_only: bool,
    ) -> Self {
        Self {
            auth,
            signer,
            limits,
            https_only,
        }
    }

    async fn read_body(
        &self,
        response: reqwest::Response,
        limit: usize,
    ) -> anyhow::Result<Vec<u8>> {
        let mut response = response;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            anyhow::ensure!(body.len() <= limit, "sandbox broker answer too large");
        }
        Ok(body)
    }

    async fn call(
        &self,
        op: &'static str,
        policy: RetryPolicy,
        timeout: Duration,
        method: &str,
        path_and_query: &str,
        resource_id: &str,
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<(reqwest::StatusCode, Vec<u8>)> {
        let unsent = |error| never_left(away(error));
        self.auth.gate().check().map_err(unsent)?;
        let cached = if ENDS_OR_READS.contains(&op) {
            self.auth.known().await
        } else {
            self.auth.authenticated().await
        }
        .map_err(unsent)?;
        let url = format!(
            "{}{}",
            cached.identity.base_url.trim_end_matches('/'),
            path_and_query
        );
        let receiver = cached.identity.signer;
        let signer = &self.signer;
        let client = cached.client.clone();
        let method_owned = method.to_string();
        let method_parsed: reqwest::Method = method_owned
            .parse()
            .map_err(|_| anyhow::anyhow!("unsupported method {method_owned:?}"))?;
        let path_owned = path_and_query.to_string();
        let resource_owned = resource_id.to_string();
        let body = body.unwrap_or_default();
        let response = send_with_retry(policy, timeout, move |remaining| {
            let signed = match signer.sign_request(
                receiver,
                &method_owned,
                &path_owned,
                &resource_owned,
                &body,
            ) {
                Ok(signed) => signed,
                Err(error) => {
                    return Box::pin(async move { Err(error) })
                        as futures::future::BoxFuture<'static, anyhow::Result<reqwest::Response>>;
                }
            };
            let mut request = client
                .request(method_parsed.clone(), &url)
                .timeout(remaining)
                .header("X-Wallet-Address", &signed.wallet)
                .header("X-Signed-Message", &signed.signed_message)
                .header("X-Wallet-Signature", &signed.signature);
            if body.is_empty() {
                request = request.header("Content-Length", "0");
            } else {
                request = request
                    .header("Content-Type", "application/json")
                    .body(body.clone());
            }
            Box::pin(async move { request.send().await.map_err(Into::into) })
                as futures::future::BoxFuture<'static, anyhow::Result<reqwest::Response>>
        })
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                return Err(self.no_answer(op, policy, error, &cached).await);
            }
        };
        let status = response.status();
        let body = self.read_body(response, self.limits.body_limit).await?;
        Ok((status, body))
    }

    async fn no_answer(
        &self,
        op: &'static str,
        policy: RetryPolicy,
        error: anyhow::Error,
        cached: &CachedAuth,
    ) -> anyhow::Error {
        let connection_failed = error
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|reqwest_error| reqwest_error.is_connect());
        if !connection_failed && self.auth.broker_still_answered(cached).await {
            return anyhow::Error::new(crate::broker::NoAnswer { op });
        }
        self.auth.note_no_answer(cached.generation).await;
        let error = away(error.context(op).context(anyhow::anyhow!(BROKER_SILENT)));
        // A strict call is repeated only while no connection could be made.
        if connection_failed && policy == RetryPolicy::Strict {
            never_left(error)
        } else {
            error
        }
    }

    fn refusal(op: &'static str, status: reqwest::StatusCode, body: &[u8]) -> anyhow::Error {
        BrokerError::parse(op, status.as_u16(), &String::from_utf8_lossy(body)).into()
    }

    /// Sends what a wallet signed as it signed it, once: the broker takes a
    /// message a single time.
    async fn relay(
        &self,
        op: &'static str,
        method: &str,
        path: &str,
        envelope: &SandboxEnvelope,
        body: &str,
    ) -> anyhow::Result<(u16, String)> {
        self.auth.gate().check()?;
        let cached = self.auth.authenticated().await?;
        let url = format!("{}{}", cached.identity.base_url.trim_end_matches('/'), path);
        let method: reqwest::Method = method
            .parse()
            .map_err(|_| anyhow::anyhow!("unsupported method {method:?}"))?;
        let signature = format!("0x{}", hex::encode(envelope.wallet_signature.as_ref()));
        let wallet = format!("{:#x}", envelope.wallet_address);
        let message = envelope.signed_message_b64.clone();
        let body = body.as_bytes().to_vec();
        let client = cached.client.clone();
        let response = send_with_retry(
            RetryPolicy::Strict,
            self.limits.other,
            move |remaining| {
                let mut request = client
                    .request(method.clone(), &url)
                    .timeout(remaining)
                    .header("X-Wallet-Address", &wallet)
                    .header("X-Signed-Message", &message)
                    .header("X-Wallet-Signature", &signature);
                if !body.is_empty() {
                    request = request.body(body.clone());
                } else if method != reqwest::Method::GET {
                    request = request.header("Content-Length", "0");
                }
                Box::pin(async move { request.send().await.map_err(Into::into) })
                    as futures::future::BoxFuture<'static, anyhow::Result<reqwest::Response>>
            },
        )
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => return Err(self.no_answer(op, RetryPolicy::Strict, error, &cached).await),
        };
        let status = response.status();
        let body = self.read_body(response, self.limits.relay_limit).await?;
        Ok((status.as_u16(), String::from_utf8_lossy(&body).to_string()))
    }
}

fn signed_action(envelope: &SandboxEnvelope) -> anyhow::Result<String> {
    use base64::Engine as _;
    let message = base64::engine::general_purpose::STANDARD
        .decode(envelope.signed_message_b64.as_bytes())?;
    let signed: serde_json::Value = serde_json::from_slice(&message)?;
    Ok(signed["action"].as_str().unwrap_or_default().to_string())
}

#[async_trait]
impl BrokerApi for HttpBroker {
    async fn identity(&self) -> anyhow::Result<BrokerIdentity> {
        self.auth.identity().await
    }

    async fn known_identity(&self) -> anyhow::Result<BrokerIdentity> {
        Ok(self.auth.known().await?.identity)
    }

    async fn create(
        &self,
        seal_id: SealId,
        payer: Address,
        body: &serde_json::Value,
    ) -> anyhow::Result<Placed> {
        let body_bytes = serde_json::to_vec(body)?;
        let (status, raw) = self
            .call(
                "create",
                RetryPolicy::Strict,
                self.limits.create,
                "POST",
                &format!("/api/sandbox?on_behalf_of={payer:#x}"),
                "",
                Some(body_bytes),
            )
            .await?;
        if !status.is_success() {
            return Err(Self::refusal("create", status, &raw));
        }
        let text = String::from_utf8_lossy(&raw).to_string();
        let answer: serde_json::Value = serde_json::from_slice(&raw)?;
        let id = answer["id"].as_str().unwrap_or_default().to_string();
        let provider_app_id = answer["provider_app_id"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        anyhow::ensure!(
            !id.is_empty() && !provider_app_id.is_empty(),
            "sandbox broker create: a 2xx answer without a usable id or provider_app_id"
        );
        let preview_urls = answer["preview_urls"]
            .as_object()
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|(port, url)| {
                        let port: u16 = port.parse().ok()?;
                        url.as_str().map(|url| (port, url.to_string()))
                    })
                    .collect::<BTreeMap<u16, String>>()
            })
            .unwrap_or_default();
        Ok(Placed {
            sandbox: SandboxCreateResponse {
                id,
                state: answer["state"].as_str().map(str::to_string),
                created_at: answer["createdAt"].as_str().map(str::to_string),
                container_pubkey: created_container_pubkey(&text, seal_id),
            },
            provider_app_id,
            preview_urls,
            hourly_micros: answer["hourly_micros"].as_i64(),
            stopped_hourly_micros: answer["stopped_hourly_micros"].as_i64(),
        })
    }

    async fn start(&self, sandbox_id: &str) -> anyhow::Result<()> {
        self.lifecycle("start", sandbox_id).await
    }

    async fn stop(&self, sandbox_id: &str) -> anyhow::Result<()> {
        self.lifecycle("stop", sandbox_id).await
    }

    async fn delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
        let (status, raw) = self
            .call(
                "delete",
                RetryPolicy::Idempotent,
                self.limits.lifecycle,
                "DELETE",
                &format!("/api/sandbox/{sandbox_id}"),
                sandbox_id,
                None,
            )
            .await?;
        if status.is_success()
            || (status.as_u16() == 404
                && BrokerError::parse("delete", 404, &String::from_utf8_lossy(&raw)).code
                    == "not_found")
        {
            return Ok(());
        }
        Err(Self::refusal("delete", status, &raw))
    }

    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        let (status, raw) = self
            .call(
                "get",
                RetryPolicy::Idempotent,
                self.limits.other,
                "GET",
                &format!("/api/sandbox/{sandbox_id}"),
                sandbox_id,
                None,
            )
            .await?;
        if status.as_u16() == 404 {
            let refused = BrokerError::parse("get", 404, &String::from_utf8_lossy(&raw));
            if refused.code == "not_found" {
                return Ok(None);
            }
            anyhow::bail!("sandbox broker get: a 404 that is not the broker's own");
        }
        if !status.is_success() {
            return Err(Self::refusal("get", status, &raw));
        }
        let answer: serde_json::Value = serde_json::from_slice(&raw)?;
        let id = answer["id"].as_str().unwrap_or_default().to_string();
        anyhow::ensure!(
            !id.is_empty(),
            "sandbox broker get: a 2xx answer without an id"
        );
        Ok(Some(SandboxInfo {
            id,
            state: answer["state"].as_str().unwrap_or_default().to_string(),
            desired_state: answer["desiredState"].as_str().map(str::to_string),
            stop_reason: answer["stop_reason"]
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    answer["stop_asked_at"]
                        .is_i64()
                        .then(|| "stop_asked".to_string())
                }),
        }))
    }

    async fn ordered_for(&self, payer: Address) -> anyhow::Result<Vec<Ordered>> {
        let (status, raw) = self
            .call(
                "ordered_for",
                RetryPolicy::Idempotent,
                self.limits.other,
                "GET",
                &format!("/api/sandbox?on_behalf_of={payer:#x}"),
                "",
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(Self::refusal("ordered_for", status, &raw));
        }
        let answer: Vec<serde_json::Value> = serde_json::from_slice(&raw)?;
        Ok(answer
            .into_iter()
            .filter(|order| order["id"].as_str().is_some_and(|id| !id.is_empty()))
            .map(|order| Ordered {
                sandbox_id: order["id"].as_str().unwrap_or_default().to_string(),
                seal_id: order["labels"]["0g-seal-id"].as_str().and_then(|hex| {
                    let hex = hex.strip_prefix("0x").unwrap_or(hex);
                    (hex.len() == 64 && hex::decode(hex).is_ok())
                        .then(|| SealId::from_slice(&hex::decode(hex).unwrap()))
                }),
                ordered_at: order["ordered_at"].as_i64(),
            })
            .collect())
    }

    async fn payer_account(&self, payer: Address) -> anyhow::Result<PayerAccount> {
        let (status, raw) = self
            .call(
                "payer_account",
                RetryPolicy::Idempotent,
                self.limits.other,
                "GET",
                &format!("/v1/account?on_behalf_of={payer:#x}"),
                "",
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(Self::refusal("payer_account", status, &raw));
        }
        let answer: serde_json::Value = serde_json::from_slice(&raw)?;
        let serve = answer["serve"]
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("the broker's account answer has no boolean serve"))?;
        Ok(PayerAccount {
            serve,
            reason: answer["reason"].as_str().unwrap_or_default().to_string(),
            left_micros: answer["left_micros"].as_i64(),
        })
    }

    async fn grant(&self, owner: Address) -> anyhow::Result<Option<SandboxGrant>> {
        let (status, raw) = self
            .call(
                "grant",
                RetryPolicy::Idempotent,
                self.limits.other,
                "GET",
                &format!("/api/grants/{owner:#x}/{:#x}", self.signer.address()),
                "",
                None,
            )
            .await?;
        if status.as_u16() == 404 {
            let refused = BrokerError::parse("grant", 404, &String::from_utf8_lossy(&raw));
            if refused.code == "no grant" {
                return Ok(None);
            }
        }
        if !status.is_success() {
            return Err(Self::refusal("grant", status, &raw));
        }
        Ok(Some(serde_json::from_slice(&raw)?))
    }

    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        _revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        let action = signed_action(envelope)?;
        let (method, path) = if action == "POST:/api/grants" {
            ("POST", "/api/grants")
        } else if let Some(address) = action.strip_prefix("DELETE:/api/grants/0x") {
            anyhow::ensure!(
                address.len() == 40 && hex::decode(address).is_ok(),
                "the signed action names no grant route of the broker: {action:?}"
            );
            ("DELETE", &action[7..])
        } else {
            anyhow::bail!("the signed action names no grant route of the broker: {action:?}");
        };
        self.relay("relay_grant", method, path, envelope, body.unwrap_or_default())
            .await
    }

    async fn relay_account(&self, envelope: &SandboxEnvelope) -> anyhow::Result<(u16, String)> {
        let action = signed_action(envelope)?;
        anyhow::ensure!(
            action == "GET:/v1/account",
            "the signed action does not ask the broker about an account: {action:?}"
        );
        self.relay("relay_account", "GET", "/v1/account", envelope, "")
            .await
    }

    async fn offers(&self) -> anyhow::Result<Vec<Offer>> {
        let (status, raw) = self
            .call(
                "offers",
                RetryPolicy::Idempotent,
                self.limits.other,
                "GET",
                "/v1/listings",
                "",
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(Self::refusal("offers", status, &raw));
        }
        let answer: serde_json::Value = serde_json::from_slice(&raw)?;
        let listings = answer["listings"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("sandbox broker list: no listings in the answer"))?;
        Ok(listings
            .iter()
            .filter_map(|entry| {
                let app_id = entry["app_id"].as_str()?.to_string();
                if app_id.is_empty() {
                    return None;
                }
                let url = entry["url"].as_str()?.to_string();
                if self.https_only && !url.starts_with("https://") {
                    return None;
                }
                Some(Offer {
                    app_id,
                    url,
                    listed: entry["state"].as_str() == Some("listed"),
                    signer: entry["signer"].as_str().and_then(|s| s.parse().ok()),
                    snapshots: entry["snapshots"]
                        .as_array()
                        .map(|snapshots| {
                            snapshots
                                .iter()
                                .filter_map(|snapshot| {
                                    if snapshot["image_hash"].as_str().is_none() {
                                        return None;
                                    }
                                    Some(crate::broker::SnapshotOffer {
                                        name: snapshot["name"]
                                            .as_str()
                                            .unwrap_or_default()
                                            .to_string(),
                                        image_hash: snapshot["image_hash"]
                                            .as_str()
                                            .unwrap_or_default()
                                            .to_string(),
                                        hourly_micros: snapshot["hourly_micros"].as_i64(),
                                        stopped_hourly_micros: snapshot["stopped_hourly_micros"]
                                            .as_i64(),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            })
            .collect())
    }
}

impl HttpBroker {
    async fn lifecycle(&self, verb: &'static str, sandbox_id: &str) -> anyhow::Result<()> {
        let (status, raw) = self
            .call(
                verb,
                RetryPolicy::Strict,
                self.limits.lifecycle,
                "POST",
                &format!("/api/sandbox/{sandbox_id}/{verb}"),
                sandbox_id,
                None,
            )
            .await?;
        if status.is_success() {
            return Ok(());
        }
        Err(Self::refusal(verb, status, &raw))
    }
}

#[cfg(test)]
mod broker_call_tests {
    use super::{send_with_retry, RetryPolicy};
    use crate::broker::{BrokerApi, BrokerError, BrokerIdentity};
    use crate::broker_http::standin::{Reaction, Recorded, Standin};
    use crate::broker_http::wire::{
        admin, answer_from, fast_limits, owner_envelope, recorded, BROKER_APP, BROKER_SIGNER,
        RECORDED_GRANT_AT, RECORDED_GRANT_UNTIL, RECORDED_ORDER_AT, RECORDED_PROVIDER_URL,
        RECORDED_SEAL, RECORDED_USER,
    };
    use crate::broker_http::HttpBroker;
    use crate::identity::{BrokerAuthSettings, BrokerAuthenticator, BrokerGate};
    use crate::sandbox::{sha256_hex, SandboxGrant};
    use alloy::primitives::Address;
    use base64::Engine as _;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn admin_signer() -> crate::sandbox::AdminSigner {
        admin()
    }

    async fn broker_fixture(
        handler: crate::broker_http::standin::Handler,
    ) -> (HttpBroker, Standin) {
        let server = Standin::start(handler).await;
        let auth = BrokerAuthenticator::new(
            BROKER_APP.into(),
            server.url.clone(),
            None,
            BrokerGate::production(crate::identity::unix_now_fn()),
            crate::identity::unix_now_fn(),
            BrokerAuthSettings {
                info_timeout: Duration::from_millis(400),
                healthz_limit: Duration::from_millis(300),
                ..BrokerAuthSettings::default()
            },
        );
        let broker = HttpBroker::new(Arc::new(auth), admin(), fast_limits(), true);
        (broker, server)
    }

    fn info_route(recorded: &Recorded) -> bool {
        recorded.path == "/api/info" || recorded.path.ends_with("/api/info")
    }

    fn info_handler(
        inner: crate::broker_http::standin::Handler,
    ) -> crate::broker_http::standin::Handler {
        Arc::new(move |recorded: &Recorded| {
            if info_route(recorded) {
                return answer_from("broker info");
            }
            inner(recorded)
        })
    }

    fn answer(status: u16, body: serde_json::Value) -> Reaction {
        Reaction::Answer {
            status,
            body: body.to_string().into_bytes(),
        }
    }

    fn check_signature(
        recorded: &Recorded,
        wallet: Address,
        action: &str,
        body: &[u8],
        broker_signer: Address,
    ) -> String {
        let message_b64 = recorded
            .headers
            .get("x-signed-message")
            .expect("X-Signed-Message header");
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(message_b64)
            .unwrap();
        let canonical: serde_json::Value = serde_json::from_slice(&msg_bytes).unwrap();
        assert_eq!(canonical["action"], action, "{action}");
        assert_eq!(canonical["body_sha256"], sha256_hex(body), "{action}");
        assert_eq!(canonical["provider"], format!("{broker_signer:#x}"));
        let now = chrono::Utc::now().timestamp();
        let expires_at = canonical["expires_at"].as_i64().unwrap();
        assert!(expires_at > now && expires_at <= now + 300);
        let sig = recorded
            .headers
            .get("x-wallet-signature")
            .unwrap()
            .trim_start_matches("0x");
        let recovered = crate::crypto::recover_prehash_signer(
            &crate::sandbox::eip191_digest(&msg_bytes),
            &hex::decode(sig).unwrap(),
        )
        .unwrap();
        assert_eq!(recovered, wallet);
        assert_eq!(
            recorded.headers.get("x-wallet-address").unwrap(),
            &format!("{wallet:#x}")
        );
        assert!(canonical["nonce"].as_str().unwrap().len() >= 16);
        canonical["nonce"].as_str().unwrap().to_string()
    }

    fn placed_body() -> serde_json::Value {
        crate::broker_http::wire::recorded_json("create")
    }

    fn payer() -> Address {
        RECORDED_USER
    }

    #[tokio::test]
    async fn a_create_posts_the_signed_body_to_on_behalf_of_and_parses_the_placed_answer() {
        let inner = info_handler(Arc::new(|_: &Recorded| answer_from("create")));
        let (broker, server) = broker_fixture(inner).await;
        let body = serde_json::json!({
            "snapshot": "agentic-1",
            "env": {"SEAL_BOOT_TICKET": "secret-ticket-value", "SEAL_SECRET_ENV": "sealed-key"},
            "publicPorts": [8080],
            "seal_id": hex::encode(RECORDED_SEAL.as_slice()),
            "sealed": true,
        });
        let placed = broker.create(RECORDED_SEAL, payer(), &body).await.unwrap();
        let recorded = &server.requests.lock().unwrap()[1];
        assert_eq!(recorded.method, "POST");
        assert_eq!(
            recorded.path,
            format!("/api/sandbox?on_behalf_of={:#x}", payer())
        );
        assert_eq!(recorded.body, serde_json::to_vec(&body).unwrap());
        check_signature(
            recorded,
            admin().address(),
            &format!("POST:/api/sandbox?on_behalf_of={:#x}", payer()),
            &recorded.body,
            BROKER_SIGNER,
        );
        assert_eq!(placed.sandbox.id, "sbx-1-2");
        assert_eq!(placed.sandbox.state.as_deref(), Some("started"));
        assert_eq!(placed.sandbox.created_at, None);
        assert_eq!(
            placed.sandbox.container_pubkey.as_deref(),
            Some(&crate::broker_http::wire::RECORDED_CONTAINER_KEY[..])
        );
        assert_eq!(placed.provider_app_id, "prov-app");
        assert_eq!(
            placed.preview_urls,
            std::collections::BTreeMap::from([(
                8080,
                "http://8080-sbx-1-2.preview.example".to_string()
            )])
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_create_answer_without_an_id_or_a_provider_app_id_is_a_plain_error() {
        for missing in ["id", "provider_app_id"] {
            let inner = info_handler(Arc::new(move |_: &Recorded| {
                let mut body = placed_body();
                body[missing] = serde_json::Value::String(String::new());
                answer(200, body)
            }));
            let (broker, server) = broker_fixture(inner).await;
            let error = broker
                .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
                .await
                .unwrap_err();
            assert!(
                error.downcast_ref::<BrokerError>().is_none(),
                "an order may exist: {error:#}"
            );
            assert!(!error.to_string().contains("does not answer"));
            server.stop();
        }
    }

    #[tokio::test]
    async fn a_preview_address_without_a_port_costs_neither_the_others_nor_the_create() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            let mut body = placed_body();
            body["preview_urls"] = serde_json::json!({
                "8080": "http://8080-sb-1.preview.example",
                "web": "http://web-sb-1.preview.example",
                "70000": "http://70000-sb-1.preview.example",
            });
            answer(200, body)
        }));
        let (broker, server) = broker_fixture(inner).await;
        let placed = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(placed.preview_urls.into_keys().collect::<Vec<_>>(), [8080]);
        server.stop();
    }

    #[tokio::test]
    async fn a_refused_create_comes_back_as_the_brokers_error() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer_from("create without a grant")
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap_err();
        let refused = error.downcast_ref::<BrokerError>().expect("BrokerError");
        assert_eq!(
            (
                refused.op,
                refused.status,
                refused.code.as_str(),
                refused.detail.as_str()
            ),
            ("create", 403, "no_grant", "create")
        );
        server.stop();
    }

    #[tokio::test]
    async fn start_and_stop_post_the_signed_lifecycle_routes_once() {
        for verb in ["start", "stop"] {
            let inner = info_handler(Arc::new(move |_: &Recorded| answer_from(verb)));
            let (broker, server) = broker_fixture(inner).await;
            if verb == "start" {
                broker.start("sb-1").await.unwrap();
            } else {
                broker.stop("sb-1").await.unwrap();
            }
            let recorded = &server.requests.lock().unwrap()[1];
            assert_eq!(recorded.method, "POST");
            assert_eq!(recorded.path, format!("/api/sandbox/sb-1/{verb}"));
            check_signature(
                recorded,
                admin().address(),
                &format!("POST:/api/sandbox/sb-1/{verb}"),
                &[],
                BROKER_SIGNER,
            );
            server.stop();
        }
    }

    #[tokio::test]
    async fn a_refused_lifecycle_call_comes_back_as_the_brokers_error() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer_from("start without a grant")
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.start("sb-1").await.unwrap_err();
        let refused = error.downcast_ref::<BrokerError>().expect("BrokerError");
        assert_eq!(
            (
                refused.op,
                refused.status,
                refused.code.as_str(),
                refused.detail.as_str()
            ),
            ("start", 403, "no_grant", "start")
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_delete_accepts_200_202_and_a_not_found() {
        for status in [200, 202, 404] {
            let inner = info_handler(Arc::new(move |_: &Recorded| {
                if status == 404 {
                    answer_from("delete once more")
                } else if status == 200 {
                    answer_from("delete")
                } else {
                    Reaction::Answer {
                        status,
                        body: recorded("delete").1,
                    }
                }
            }));
            let (broker, server) = broker_fixture(inner).await;
            broker.delete("sb-1").await.unwrap();
            let recorded = &server.requests.lock().unwrap()[1];
            assert_eq!(recorded.method, "DELETE");
            assert_eq!(recorded.path, "/api/sandbox/sb-1");
            check_signature(
                recorded,
                admin().address(),
                "DELETE:/api/sandbox/sb-1",
                &[],
                BROKER_SIGNER,
            );
            server.stop();
        }
    }

    #[tokio::test]
    async fn a_delete_refusal_is_an_error() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(500, serde_json::json!({"error": "internal"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.delete("sb-1").await.unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_some(), "{error:#}");
        server.stop();
    }

    #[tokio::test]
    async fn a_get_maps_not_found_to_none_and_keeps_everything_else() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer_from("a sandbox of somebody else")
        }));
        let (broker, server) = broker_fixture(inner).await;
        assert!(broker.get("sb-1").await.unwrap().is_none());
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer_from("sandbox that is stopped")
        }));
        let (broker, server) = broker_fixture(inner).await;
        let read = broker.get("sb-1").await.unwrap().unwrap();
        assert_eq!(read.id, "sbx-1-2");
        assert_eq!(read.state, "stopped");
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Answer {
            status: 404,
            body: b"<html>gateway</html>".to_vec(),
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.get("sb-1").await.unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_none(), "{error:#}");
        server.stop();
    }

    #[tokio::test]
    async fn ordered_for_reads_the_seal_id_from_the_label() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            let mut orders =
                crate::broker_http::wire::recorded_json("sandboxes ordered for the user")
                    .as_array()
                    .unwrap()
                    .clone();
            orders.push(serde_json::json!({"id": "sb-2", "labels": {"0g-seal-id": "no-hex"}, "ordered_at": 1_800_000_000}));
            orders.push(serde_json::json!({"id": "sb-3", "labels": {}}));
            orders.push(serde_json::json!({"id": "sb-4"}));
            answer(200, serde_json::Value::Array(orders))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let orders = broker.ordered_for(payer()).await.unwrap();
        let recorded = &server.requests.lock().unwrap()[1];
        assert_eq!(
            recorded.path,
            format!("/api/sandbox?on_behalf_of={:#x}", payer())
        );
        check_signature(
            recorded,
            admin().address(),
            &format!("GET:/api/sandbox?on_behalf_of={:#x}", payer()),
            &[],
            BROKER_SIGNER,
        );
        assert_eq!(
            orders,
            vec![
                crate::broker::Ordered {
                    sandbox_id: "sbx-1-2".into(),
                    seal_id: Some(RECORDED_SEAL),
                    ordered_at: Some(RECORDED_ORDER_AT),
                },
                crate::broker::Ordered {
                    sandbox_id: "sb-2".into(),
                    seal_id: None,
                    ordered_at: Some(1_800_000_000),
                },
                crate::broker::Ordered {
                    sandbox_id: "sb-3".into(),
                    seal_id: None,
                    ordered_at: None,
                },
                crate::broker::Ordered {
                    sandbox_id: "sb-4".into(),
                    seal_id: None,
                    ordered_at: None,
                },
            ]
        );
        server.stop();
    }

    #[tokio::test]
    async fn payer_account_reads_the_answer() {
        let inner = info_handler(Arc::new(|_: &Recorded| answer_from("account that serves")));
        let (broker, server) = broker_fixture(inner).await;
        let account = broker.payer_account(payer()).await.unwrap();
        let recorded = &server.requests.lock().unwrap()[1];
        assert_eq!(
            recorded.path,
            format!("/v1/account?on_behalf_of={:#x}", payer())
        );
        check_signature(
            recorded,
            admin().address(),
            &format!("GET:/v1/account?on_behalf_of={:#x}", payer()),
            &[],
            BROKER_SIGNER,
        );
        assert_eq!(
            account,
            crate::broker::PayerAccount {
                serve: true,
                reason: String::new(),
                left_micros: Some(1000000000),
            }
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_grant_is_read_for_the_owner_and_this_attestor() {
        let inner = info_handler(Arc::new(|_: &Recorded| answer_from("the grant")));
        let (broker, server) = broker_fixture(inner).await;
        let read = broker.grant(payer()).await.unwrap();
        let recorded = &server.requests.lock().unwrap()[1];
        assert_eq!(
            recorded.path,
            format!("/api/grants/{:#x}/{:#x}", payer(), admin().address())
        );
        check_signature(
            recorded,
            admin().address(),
            &format!("GET:/api/grants/{:#x}/{:#x}", payer(), admin().address()),
            &[],
            BROKER_SIGNER,
        );
        assert_eq!(
            read,
            Some(SandboxGrant {
                owner: format!("{:#x}", crate::broker_http::wire::RECORDED_USER),
                grantee: "0x1b13c1ef24a8010f96b5211f6dd97414e9f83571".into(),
                actions: vec![
                    "create".into(),
                    "start".into(),
                    "stop".into(),
                    "delete".into()
                ],
                valid_until: RECORDED_GRANT_UNTIL,
                created_at: RECORDED_GRANT_AT,
            })
        );
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| answer_from("no grant to look up")));
        let (broker, server) = broker_fixture(inner).await;
        assert_eq!(broker.grant(payer()).await.unwrap(), None);
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(500, serde_json::json!({"error": "internal"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.grant(payer()).await.unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_some(), "{error:#}");
        server.stop();
    }

    #[tokio::test]
    async fn offers_drops_entries_without_an_app_id_or_an_https_url() {
        let mut listings = crate::broker_http::wire::recorded_json("price list")
            .as_object()
            .unwrap()["listings"]
            .as_array()
            .unwrap()
            .clone();
        listings.push(
            serde_json::json!({"app_id": "", "url": "https://empty.test", "state": "listed"}),
        );
        listings.push(serde_json::json!({"url": "https://no-app.test", "state": "listed"}));
        listings.push(
            serde_json::json!({"app_id": "prov-2", "url": "http://plain.test", "state": "listed"}),
        );
        listings.push(serde_json::json!({"app_id": "prov-3", "url": "https://prov-3.test", "signer": "", "state": "stopped"}));
        listings.push(serde_json::json!({"app_id": "prov-4", "url": "https://prov-4.test", "state": "suspended", "signer": format!("{:#x}", Address::repeat_byte(0x9c))}));
        let listings = serde_json::json!({"listings": listings});
        let inner = info_handler(Arc::new(move |_: &Recorded| answer(200, listings.clone())));
        let (broker, server) = broker_fixture(inner).await;
        let offers = broker.offers().await.unwrap();
        let recorded = &server.requests.lock().unwrap()[1];
        assert_eq!(recorded.path, "/v1/listings");
        check_signature(
            recorded,
            admin().address(),
            "GET:/v1/listings",
            &[],
            BROKER_SIGNER,
        );
        assert_eq!(
            offers,
            vec![
                crate::broker::Offer {
                    app_id: "prov-app".into(),
                    url: RECORDED_PROVIDER_URL.into(),
                    listed: true,
                    signer: Some(crate::broker_http::wire::RECORDED_PROVIDER_SIGNER),
                    snapshots: vec![crate::broker::SnapshotOffer {
                        name: "agentdna-base".into(),
                        image_hash: "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932".into(),
                        hourly_micros: Some(37800),
                        stopped_hourly_micros: None,
                    }],
                },
                crate::broker::Offer {
                    app_id: "prov-3".into(),
                    url: "https://prov-3.test".into(),
                    listed: false,
                    signer: None,
                    snapshots: vec![],
                },
                crate::broker::Offer {
                    app_id: "prov-4".into(),
                    url: "https://prov-4.test".into(),
                    listed: false,
                    signer: Some(Address::repeat_byte(0x9c)),
                    snapshots: vec![],
                },
            ]
        );
        server.stop();
    }

    #[tokio::test]
    async fn relay_grant_forwards_the_owners_headers_and_body_byte_for_byte() {
        let envelope = owner_envelope("POST:/api/grants");
        let body = r#"{"actions":["create"],"valid_until":4102444800}"#;
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer_from("the owner allows the app")
        }));
        let (broker, server) = broker_fixture(inner).await;
        let (status, answer) = broker
            .relay_grant(&envelope, Some(body), false)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            answer,
            String::from_utf8_lossy(&recorded("the owner allows the app").1)
        );
        let recorded = &server.requests.lock().unwrap()[1];
        assert_eq!(recorded.method, "POST");
        assert_eq!(recorded.path, "/api/grants");
        assert_eq!(recorded.body, body.as_bytes().to_vec());
        assert_eq!(
            recorded.headers.get("x-wallet-address").unwrap(),
            &format!("{:#x}", envelope.wallet_address)
        );
        assert_eq!(
            recorded.headers.get("x-signed-message").unwrap(),
            &envelope.signed_message_b64
        );
        assert_eq!(
            recorded.headers.get("x-wallet-signature").unwrap(),
            &format!("0x{}", hex::encode(envelope.wallet_signature.as_ref()))
        );
        assert!(!recorded.headers.contains_key("x-app-id"));
        server.stop();

        let envelope =
            owner_envelope("DELETE:/api/grants/0x1111111111111111111111111111111111111111");
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer_from("the owner takes the grant back")
        }));
        let (broker, server) = broker_fixture(inner).await;
        let (status, answer) = broker.relay_grant(&envelope, None, true).await.unwrap();
        let revoked = crate::broker_http::wire::recorded("the owner takes the grant back").1;
        assert_eq!(status, 200);
        assert_eq!(answer, String::from_utf8_lossy(&revoked));
        let recorded = &server.requests.lock().unwrap()[1];
        assert_eq!(recorded.method, "DELETE");
        assert_eq!(
            recorded.path,
            "/api/grants/0x1111111111111111111111111111111111111111"
        );
        assert!(recorded.body.is_empty());
        server.stop();
    }

    #[tokio::test]
    async fn relay_grant_refuses_any_other_action_before_it_is_sent() {
        for action in [
            "GET:/api/grants",
            "POST:/api/grants/0x1111111111111111111111111111111111111111",
            "DELETE:/api/grants",
            "POST:/api/sandbox",
        ] {
            let envelope = owner_envelope(action);
            let inner = info_handler(Arc::new(|_: &Recorded| answer(200, serde_json::json!({}))));
            let (broker, server) = broker_fixture(inner).await;
            let error = broker
                .relay_grant(&envelope, None, false)
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("does not answer"), "{error:#}");
            assert_eq!(server.count(), 0, "nothing was sent");
            server.stop();
        }
    }

    #[tokio::test]
    async fn relay_account_asks_with_the_wallets_own_headers_and_hands_every_answer_back() {
        let envelope = owner_envelope("GET:/v1/account");
        for (status, answered) in [
            (200, r#"{"account_id":"a","serve":true}"#),
            (403, r#"{"error":"unknown_key"}"#),
            (503, r#"{"error":"account_unavailable"}"#),
        ] {
            let inner = info_handler(Arc::new(move |_: &Recorded| Reaction::Answer {
                status,
                body: answered.as_bytes().to_vec(),
            }));
            let (broker, server) = broker_fixture(inner).await;
            let answer = broker.relay_account(&envelope).await.unwrap();
            assert_eq!(answer, (status, answered.to_string()));
            let recorded = &server.requests.lock().unwrap()[1];
            assert_eq!(
                (recorded.method.as_str(), recorded.path.as_str(), recorded.body.len()),
                ("GET", "/v1/account", 0)
            );
            assert_eq!(
                recorded.headers.get("x-wallet-address").unwrap(),
                &format!("{:#x}", envelope.wallet_address)
            );
            assert_eq!(
                recorded.headers.get("x-signed-message").unwrap(),
                &envelope.signed_message_b64
            );
            assert_eq!(
                recorded.headers.get("x-wallet-signature").unwrap(),
                &format!("0x{}", hex::encode(envelope.wallet_signature.as_ref()))
            );
            assert!(!recorded.headers.contains_key("x-app-id"));
            server.stop();
        }
    }

    #[tokio::test]
    async fn relay_account_refuses_any_other_action_before_it_is_sent() {
        for action in ["POST:/api/grants", "GET:/api/sandbox", "GET:/v1/account?x=1", ""] {
            let inner = info_handler(Arc::new(|_: &Recorded| answer(200, serde_json::json!({}))));
            let (broker, server) = broker_fixture(inner).await;
            let error = broker
                .relay_account(&owner_envelope(action))
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("does not answer"), "{error:#}");
            assert_eq!(server.count(), 0, "nothing was sent for {action:?}");
            server.stop();
        }
    }

    #[tokio::test]
    async fn a_relay_answer_larger_than_sixty_four_kib_is_refused() {
        let envelope = owner_envelope("POST:/api/grants");
        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Answer {
            status: 200,
            body: vec![b'x'; 65 * 1024],
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .relay_grant(&envelope, Some("{}"), false)
            .await
            .unwrap_err();
        assert!(!error.to_string().contains("does not answer"), "{error:#}");
        server.stop();
    }

    #[tokio::test]
    async fn refused_connections_are_retried_for_a_create_and_one_order_is_taken() {
        let inner = info_handler(Arc::new(|_: &Recorded| answer_from("create")));
        let (broker, server) = broker_fixture(inner).await;
        broker.identity().await.unwrap();
        server.stop();
        let addr = server.addr;
        let call = tokio::spawn(async move {
            broker
                .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
                .await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let handler = info_handler(Arc::new(|_: &Recorded| answer_from("create")));
        let server = Standin::start_at(handler, addr).await;
        let placed = call.await.unwrap().unwrap();
        assert_eq!(placed.sandbox.id, "sbx-1-2");
        assert_eq!(
            server.count(),
            1,
            "one order, the third attempt is the first that lands"
        );
        server.stop();
    }

    /// Runs [`send_with_retry`] against `url` and says how long each attempt
    /// was given.
    async fn attempts(url: &str, policy: RetryPolicy, limit: Duration) -> Vec<Duration> {
        let given = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (log, url) = (given.clone(), url.to_string());
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let sent = send_with_retry(policy, limit, move |left| {
            log.lock().unwrap().push(left);
            let request = client.get(&url).timeout(Duration::from_millis(100));
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(request.send().await?)
            })
        });
        sent.await.unwrap_err();
        let given = given.lock().unwrap().clone();
        given
    }

    #[tokio::test]
    async fn the_attempts_share_one_time_limit() {
        let limit = Duration::from_secs(9);
        let given = attempts("http://127.0.0.1:1/", RetryPolicy::Strict, limit).await;
        assert_eq!(given.len(), 3);
        // Each took 300 ms, and the pauses are 200 and 800 ms.
        assert!(given[1] <= limit - Duration::from_millis(500), "{given:?}");
        assert!(given[2] <= limit - Duration::from_millis(1600), "{given:?}");
    }

    #[tokio::test]
    async fn a_create_that_may_have_arrived_is_not_sent_again() {
        let server = Standin::start(Arc::new(|_: &Recorded| Reaction::Hang)).await;
        let limit = Duration::from_secs(9);
        for (policy, sent) in [(RetryPolicy::Strict, 1), (RetryPolicy::Idempotent, 3)] {
            assert_eq!(attempts(&server.url, policy, limit).await.len(), sent);
        }
        server.stop();
    }

    #[tokio::test]
    async fn an_answered_five_hundred_is_not_resent_for_a_create() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(500, serde_json::json!({"error": "internal"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_some(), "{error:#}");
        assert_eq!(server.count(), 2, "/api/info and one create");
        server.stop();
    }

    #[tokio::test]
    async fn an_answered_five_hundred_is_not_resent_for_a_delete() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(500, serde_json::json!({"error": "internal"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.delete("sb-1").await.unwrap_err();
        let refused = error.downcast_ref::<BrokerError>().expect("BrokerError");
        assert_eq!(refused.status, 500);
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(500, serde_json::json!({"error": "internal"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.delete("sb-1").await.unwrap_err();
        let requests = server.requests.lock().unwrap();
        assert!(error.downcast_ref::<BrokerError>().is_some(), "{error:#}");
        assert_eq!(
            requests.len(),
            2,
            "/api/info and one delete: the broker answered, that is the answer"
        );
        server.stop();
    }

    fn hits(server: &Standin, path: &str) -> usize {
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|recorded| recorded.path == path)
            .count()
    }

    async fn fixture_with_limits(
        handler: crate::broker_http::standin::Handler,
        other: std::time::Duration,
    ) -> (HttpBroker, Standin) {
        let server = Standin::start(handler).await;
        let auth = BrokerAuthenticator::new(
            BROKER_APP.into(),
            server.url.clone(),
            None,
            BrokerGate::production(crate::identity::unix_now_fn()),
            crate::identity::unix_now_fn(),
            BrokerAuthSettings {
                info_timeout: Duration::from_millis(400),
                healthz_limit: Duration::from_millis(700),
                ..BrokerAuthSettings::default()
            },
        );
        let mut limits = fast_limits();
        limits.other = other;
        let broker = HttpBroker::new(Arc::new(auth), admin(), limits, true);
        (broker, server)
    }

    fn routes(answers: Vec<(String, Reaction)>) -> crate::broker_http::standin::Handler {
        Arc::new(move |recorded: &Recorded| {
            for (path, reaction) in &answers {
                if &recorded.path == path {
                    return reaction.clone();
                }
            }
            if info_route(recorded) {
                return answer_from("broker info");
            }
            answer(404, serde_json::json!({"error": "unmatched"}))
        })
    }

    fn is_away(error: &anyhow::Error) -> bool {
        error.downcast_ref::<crate::broker::BrokerAway>().is_some()
    }

    #[tokio::test]
    async fn a_read_answered_five_hundred_after_a_second_is_not_sent_again() {
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen_for_handler = seen.clone();
        let inner = info_handler(Arc::new(move |_: &Recorded| {
            if seen_for_handler.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Reaction::LateStatus {
                    after: Duration::from_secs(1),
                    status: 502,
                    body: br#"{"error":"provider_unreachable"}"#.to_vec(),
                }
            } else {
                answer_from("sandbox that is stopped")
            }
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.get("sbx-1").await.unwrap_err();
        let refused = error.downcast_ref::<BrokerError>().expect("BrokerError");
        assert_eq!((refused.op, refused.status), ("get", 502));
        assert!(!is_away(&error), "the broker answered: {error:?}");
        let read_again = broker.get("sbx-1").await.unwrap().expect("a sandbox");
        assert_eq!(read_again.state, "stopped");
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "one refused read, then one that goes through"
        );
        assert_eq!(hits(&server, "/api/info"), 1);
        server.stop();
    }

    #[tokio::test]
    async fn a_hanging_read_with_a_broker_that_answers_healthz_is_no_answer_and_the_gate_stays_open(
    ) {
        let handler = routes(vec![
            ("/api/sandbox/sbx-1".to_string(), Reaction::Hang),
            ("/healthz".to_string(), answer(200, serde_json::json!("ok"))),
        ]);
        let (broker, server) = fixture_with_limits(handler, Duration::from_millis(400)).await;
        let error = broker.get("sbx-1").await.unwrap_err();
        let refused = error
            .downcast_ref::<crate::broker::NoAnswer>()
            .expect("NoAnswer");
        assert_eq!(refused.op, "get");
        assert!(!is_away(&error), "the broker is there: {error:?}");
        assert_eq!(
            error.to_string(),
            crate::broker::NO_ANSWER,
            "it may have been placed: nothing says nothing happened"
        );
        let error = broker.get("sbx-1").await.unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::broker::NoAnswer>()
                .is_some_and(|no_answer| no_answer.op == "get"),
            "{error:#}"
        );
        assert_eq!(hits(&server, "/api/info"), 1, "no new identity lookup");
        assert_eq!(hits(&server, "/healthz"), 2, "one look per call");
        server.stop();
    }

    #[tokio::test]
    async fn a_hanging_read_with_a_broker_that_hangs_closes_the_way_as_today() {
        let handler = routes(vec![
            ("/api/sandbox/sbx-1".to_string(), Reaction::Hang),
            ("/healthz".to_string(), Reaction::Hang),
        ]);
        let (broker, server) = fixture_with_limits(handler, Duration::from_millis(400)).await;
        let started = Instant::now();
        let error = broker.get("sbx-1").await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{started:?}");
        assert!(
            error.to_string().contains(crate::identity::BROKER_SILENT),
            "{error:#}"
        );
        let started = Instant::now();
        let error = broker.identity().await.unwrap_err();
        assert!(
            error.to_string().contains(crate::identity::BROKER_SILENT),
            "{error:#}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "{started:?}"
        );
        server.stop();
    }

    #[tokio::test]
    async fn while_nobody_can_verify_the_broker_it_gets_only_what_ends_or_reads_something() {
        use crate::identity::{NowFn, ResolvePeerFn, ResolvedPeer};
        use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
        let clock = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let clock = clock.clone();
            Arc::new(move || clock.load(Ordering::SeqCst))
        };
        let unverified = Arc::new(AtomicBool::new(false));
        let resolve: ResolvePeerFn = {
            let (clock, unverified) = (clock.clone(), unverified.clone());
            Arc::new(move |_| {
                let now = clock.load(Ordering::SeqCst);
                let unverified = unverified.load(Ordering::SeqCst);
                Box::pin(async move {
                    anyhow::ensure!(!unverified, "the scan is away");
                    Ok(ResolvedPeer {
                        signer: BROKER_SIGNER,
                        client: reqwest::Client::builder().no_proxy().build()?,
                        expires_at: now + 240,
                    })
                })
            })
        };
        let anything = info_handler(Arc::new(|_: &Recorded| answer(200, serde_json::json!({}))));
        let server = Standin::start(anything).await;
        let auth = BrokerAuthenticator::new(
            BROKER_APP.into(),
            server.url.clone(),
            Some(resolve),
            BrokerGate::production(now.clone()),
            now,
            BrokerAuthSettings::default(),
        );
        let broker = HttpBroker::new(Arc::new(auth), admin(), fast_limits(), true);
        assert_eq!(broker.identity().await.unwrap().signer, BROKER_SIGNER);
        unverified.store(true, Ordering::SeqCst);
        clock.fetch_add(300, Ordering::SeqCst);
        server.requests.lock().unwrap().clear();

        let _ = broker.stop("sbx-1").await;
        let _ = broker.delete("sbx-1").await;
        let _ = broker.get("sbx-1").await;
        let _ = broker.ordered_for(payer()).await;
        let asked: Vec<_> = server.requests.lock().unwrap().drain(..).collect();
        let for_payer = format!("/api/sandbox?on_behalf_of={:#x}", payer());
        assert_eq!(
            asked
                .iter()
                .map(|asked| (asked.method.as_str(), asked.path.as_str()))
                .collect::<Vec<_>>(),
            [
                ("POST", "/api/sandbox/sbx-1/stop"),
                ("DELETE", "/api/sandbox/sbx-1"),
                ("GET", "/api/sandbox/sbx-1"),
                ("GET", for_payer.as_str()),
            ]
        );
        assert_eq!(broker.known_identity().await.unwrap().signer, BROKER_SIGNER);

        let order = serde_json::json!({});
        let grant = owner_envelope("POST:/api/grants");
        for (call, refused) in [
            ("identity", broker.identity().await.err()),
            ("create", broker.create(RECORDED_SEAL, payer(), &order).await.err()),
            ("start", broker.start("sbx-1").await.err()),
            ("payer_account", broker.payer_account(payer()).await.err()),
            ("grant", broker.grant(payer()).await.err()),
            ("relay_grant", broker.relay_grant(&grant, Some("{}"), false).await.err()),
            ("offers", broker.offers().await.err()),
        ] {
            let error = refused.unwrap_or_else(|| panic!("{call} needs a verified broker"));
            assert!(
                matches!(call, "identity" | "relay_grant")
                    || error.downcast_ref::<crate::broker::NeverLeft>().is_some(),
                "{call}: {error:?}"
            );
        }
        assert_eq!(server.requests.lock().unwrap().len(), 0);
        server.stop();
    }

    #[tokio::test]
    async fn a_failed_create_tells_whether_it_left() {
        let left = |error: &anyhow::Error| {
            assert!(
                error.to_string().contains(crate::identity::BROKER_SILENT),
                "{error:#}"
            );
            assert!(is_away(error), "{error:?}");
            error.downcast_ref::<crate::broker::NeverLeft>().is_none()
        };
        let create = |broker: HttpBroker| async move {
            let order = serde_json::json!({});
            let first = broker.create(RECORDED_SEAL, payer(), &order).await;
            let second = broker.create(RECORDED_SEAL, payer(), &order).await;
            (first.unwrap_err(), second.unwrap_err())
        };

        let silent = info_handler(Arc::new(|_: &Recorded| Reaction::Hang));
        let (broker, server) = broker_fixture(silent).await;
        let (unanswered, closed) = create(broker).await;
        assert!(left(&unanswered), "it may have been taken on");
        assert!(!left(&closed), "the way was closed before it was sent");
        server.stop();

        let known = info_handler(Arc::new(|_: &Recorded| answer_from("create")));
        let (broker, server) = broker_fixture(known).await;
        broker.identity().await.unwrap();
        server.stop();
        let (unreachable, _) = create(broker).await;
        assert!(!left(&unreachable), "no connection could be made");
    }

    #[tokio::test]
    async fn a_refused_connection_closes_the_way_at_once_without_a_healthz() {
        let inner = info_handler(Arc::new(|_: &Recorded| answer_from("broker info")));
        let (broker, server) = broker_fixture(inner).await;
        broker.identity().await.unwrap();
        let addr = server.addr;
        server.stop();
        for call in ["no connection", "the way is closed"] {
            let error = broker.stop("sbx-1").await.unwrap_err();
            assert!(
                error.to_string().contains(crate::identity::BROKER_SILENT),
                "{call}: {error:#}"
            );
            assert!(is_away(&error), "{call}: {error:?}");
        }
        let answering: crate::broker_http::standin::Handler = Arc::new(|_: &Recorded| {
            answer(200, serde_json::json!({"app_id": BROKER_APP, "signer": ""}))
        });
        let server = Standin::start_at(answering, addr).await;
        let started = Instant::now();
        let error = broker.identity().await.unwrap_err();
        assert!(
            error.to_string().contains(crate::identity::BROKER_SILENT),
            "{error:#}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "{started:?}"
        );
        assert_eq!(server.count(), 0, "no healthz, nothing was sent");
        server.stop();
    }

    #[tokio::test]
    async fn forty_hanging_reads_look_at_the_brokers_healthz_once() {
        let handler = routes(vec![
            ("/api/sandbox/sbx-1".to_string(), Reaction::Hang),
            ("/healthz".to_string(), Reaction::Hang),
        ]);
        let (broker, server) = fixture_with_limits(handler, Duration::from_millis(400)).await;
        let broker = Arc::new(broker);
        let mut calls = Vec::new();
        for _ in 0..40 {
            let broker = broker.clone();
            calls.push(tokio::spawn(async move {
                broker.get("sbx-1").await.map_err(|e| e.to_string())
            }));
        }
        for call in calls {
            assert!(call.await.unwrap().is_err());
        }
        assert_eq!(hits(&server, "/healthz"), 1);
        server.stop();
    }

    #[tokio::test]
    async fn a_hanging_create_is_never_sent_twice() {
        let handler = routes(vec![
            (
                format!("/api/sandbox?on_behalf_of={:#x}", payer()),
                Reaction::Hang,
            ),
            ("/healthz".to_string(), answer(200, serde_json::json!("ok"))),
        ]);
        let (broker, server) = broker_fixture(handler).await;
        let error = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::broker::NoAnswer>()
                .is_some_and(|no_answer| no_answer.op == "create"),
            "{error:#}"
        );
        assert_eq!(
            hits(
                &server,
                &format!("/api/sandbox?on_behalf_of={:#x}", payer())
            ),
            1
        );
        assert_eq!(hits(&server, "/api/info"), 1);
        server.stop();
    }


    #[tokio::test]
    async fn a_get_reads_the_brokers_stop_reason_and_a_stop_asked_at() {
        let mut stopped = placed_body();
        stopped["state"] = serde_json::json!("stopped");
        stopped["stop_reason"] = serde_json::json!("no_funds");
        let inner = info_handler(Arc::new(move |_: &Recorded| answer(200, stopped.clone())));
        let (broker, server) = broker_fixture(inner).await;
        let read = broker.get("sbx-1-2").await.unwrap().unwrap();
        assert_eq!(read.stop_reason.as_deref(), Some("no_funds"));
        server.stop();

        let mut asked = placed_body();
        asked["state"] = serde_json::json!("stopped");
        asked["stop_asked_at"] = serde_json::json!(1_800_000_000);
        let inner = info_handler(Arc::new(move |_: &Recorded| answer(200, asked.clone())));
        let (broker, server) = broker_fixture(inner).await;
        let read = broker.get("sbx-1-2").await.unwrap().unwrap();
        assert_eq!(
            read.stop_reason.as_deref(),
            Some("stop_asked"),
            "no stop_reason and a stop_asked_at: the payer had it stopped"
        );
        server.stop();

        let mut both = placed_body();
        both["state"] = serde_json::json!("stopped");
        both["stop_reason"] = serde_json::json!("no_funds");
        both["stop_asked_at"] = serde_json::json!(1_800_000_000);
        let inner = info_handler(Arc::new(move |_: &Recorded| answer(200, both.clone())));
        let (broker, server) = broker_fixture(inner).await;
        let read = broker.get("sbx-1-2").await.unwrap().unwrap();
        assert_eq!(
            read.stop_reason.as_deref(),
            Some("no_funds"),
            "the money is the reason"
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_hanging_relay_grant_with_a_broker_that_answers_healthz_is_no_answer() {
        let envelope = owner_envelope("POST:/api/grants");
        let handler = routes(vec![
            ("/api/grants".to_string(), Reaction::Hang),
            ("/healthz".to_string(), answer(200, serde_json::json!("ok"))),
        ]);
        let (broker, server) = broker_fixture(handler).await;
        let error = broker
            .relay_grant(&envelope, Some("{}"), false)
            .await
            .unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::broker::NoAnswer>()
                .is_some_and(|no_answer| no_answer.op == "relay_grant"),
            "{error:#}"
        );
        assert_eq!(hits(&server, "/healthz"), 1);
        server.stop();
    }

    #[tokio::test]
    async fn a_slow_answer_ends_at_its_request_limit_and_opens_the_silent_window() {
        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Hang));
        let (broker, server) = broker_fixture(inner).await;
        let started = Instant::now();
        let error = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5), "{started:?}");
        assert!(
            error
                .to_string()
                .contains("the sandbox broker does not answer"),
            "{error:#}"
        );
        let started = Instant::now();
        let error = broker.identity().await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("the sandbox broker does not answer"),
            "{error:#}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "{started:?}"
        );
        server.stop();
    }

    #[tokio::test]
    async fn answers_that_are_cut_off_too_long_or_no_json_are_errors() {
        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Cut));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_none(), "{error:#}");
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Answer {
            status: 200,
            body: vec![b'x'; 9 * 1024],
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_none(), "{error:#}");
        assert!(!error.to_string().contains("does not answer"), "{error:#}");
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Answer {
            status: 200,
            body: b"<html>".to_vec(),
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.get("sb-1").await.unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_none(), "{error:#}");
        server.stop();
    }

    #[tokio::test]
    async fn neither_the_create_body_nor_a_signature_reaches_an_error() {
        let secret_body = serde_json::json!({
            "env": {
                "SEAL_BOOT_TICKET": "ticket-abc-123",
                "SEAL_SECRET_ENV": "sealed-key-xyz",
            },
        });
        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Hang));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(RECORDED_SEAL, payer(), &secret_body)
            .await
            .unwrap_err();
        let text = format!("{error:#}");
        assert!(!text.contains("ticket-abc-123"), "{text}");
        assert!(!text.contains("sealed-key-xyz"), "{text}");
        assert!(!text.contains("X-"), "{text}");
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(
                400,
                serde_json::json!({"error": "bad_request", "field": "env"}),
            )
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(RECORDED_SEAL, payer(), &secret_body)
            .await
            .unwrap_err();
        let text = format!("{error:#}");
        assert!(!text.contains("ticket-abc-123"), "{text}");
        assert!(!text.contains("sealed-key-xyz"), "{text}");
        server.stop();
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let inner = info_handler(Arc::new(|_| Reaction::Redirect {
            to: "http://127.0.0.1:1/elsewhere".into(),
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.delete("sb-1").await.unwrap_err();
        let refused = error.downcast_ref::<BrokerError>().expect("BrokerError");
        assert_eq!(refused.status, 302, "the 302 itself, not where it points");
        assert_eq!(server.count(), 2, "only /api/info and the one request");
        server.stop();
    }

    #[tokio::test]
    async fn identity_names_the_broker_and_its_url() {
        let inner = info_handler(Arc::new(|_: &Recorded| answer(200, serde_json::json!({}))));
        let (broker, server) = broker_fixture(inner).await;
        let identity: BrokerIdentity = broker.identity().await.unwrap();
        assert_eq!(identity.app_id, BROKER_APP);
        assert_eq!(identity.signer, BROKER_SIGNER);
        assert_eq!(identity.base_url, server.url);
        server.stop();
    }

    #[tokio::test]
    async fn the_locked_prices_of_a_create_answer_reach_the_placement() {
        let inner = info_handler(Arc::new(move |_: &Recorded| {
            let mut body = placed_body();
            body["hourly_micros"] = serde_json::json!(37800);
            answer(200, body)
        }));
        let (broker, server) = broker_fixture(inner).await;
        let placed = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(placed.hourly_micros, Some(37800));
        assert_eq!(placed.stopped_hourly_micros, None, "the answer names none");
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| {
            let mut body = placed_body();
            body["hourly_micros"] = serde_json::json!("10800");
            body["stopped_hourly_micros"] = serde_json::json!(1.5);
            answer(200, body)
        }));
        let (broker, server) = broker_fixture(inner).await;
        let placed = broker
            .create(RECORDED_SEAL, payer(), &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(placed.hourly_micros, None, "a string is not a price");
        assert_eq!(
            placed.stopped_hourly_micros, None,
            "a fraction is not a price"
        );
        server.stop();
    }

    #[tokio::test]
    async fn the_list_keeps_each_entries_snapshots_with_their_prices() {
        let listings = serde_json::json!({
            "listings": [
                {
                    "app_id": "prov-app",
                    "url": RECORDED_PROVIDER_URL,
                    "signer": format!("{:#x}", crate::broker_http::wire::RECORDED_PROVIDER_SIGNER),
                    "state": "listed",
                    "snapshots": [
                        {
                            "name": "agentdna-base",
                            "image_hash": "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932",
                            "hourly_micros": 15000,
                            "stopped_hourly_micros": 600
                        },
                        {
                            "name": "unpriced",
                            "image_hash": "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c933",
                            "hourly_micros": "15000"
                        },
                        {
                            "image_hash": "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c934"
                        }
                    ]
                },
                {
                    "app_id": "prov-2",
                    "url": "https://prov-2.test",
                    "state": "stopped"
                }
            ]
        });
        let inner = info_handler(Arc::new(move |_: &Recorded| answer(200, listings.clone())));
        let (broker, server) = broker_fixture(inner).await;
        let offers = broker.offers().await.unwrap();
        assert_eq!(offers.len(), 2);
        assert_eq!(
            offers[0].snapshots,
            vec![
                crate::broker::SnapshotOffer {
                    name: "agentdna-base".into(),
                    image_hash:
                        "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932"
                            .into(),
                    hourly_micros: Some(15000),
                    stopped_hourly_micros: Some(600),
                },
                crate::broker::SnapshotOffer {
                    name: "unpriced".into(),
                    image_hash:
                        "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c933"
                            .into(),
                    hourly_micros: None,
                    stopped_hourly_micros: None,
                },
                crate::broker::SnapshotOffer {
                    name: String::new(),
                    image_hash:
                        "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c934"
                            .into(),
                    hourly_micros: None,
                    stopped_hourly_micros: None,
                },
            ]
        );
        assert!(offers[1].snapshots.is_empty());
        server.stop();
    }
}

#[cfg(test)]
mod deadline_tests {
    use crate::broker::BrokerApi;
    use crate::broker_http::standin::{Handler, Reaction, Recorded, Standin};
    use crate::broker_http::wire::{admin, fast_limits};
    use crate::broker_http::HttpBroker;
    use crate::identity::{BrokerAuthSettings, BrokerAuthenticator, BrokerGate};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn auth_on(url: &str) -> Arc<BrokerAuthenticator> {
        Arc::new(BrokerAuthenticator::new(
            "broker-app".into(),
            url.to_string(),
            None,
            BrokerGate::production(crate::identity::unix_now_fn()),
            crate::identity::unix_now_fn(),
            BrokerAuthSettings {
                info_timeout: Duration::from_millis(400),
                healthz_limit: Duration::from_millis(300),
                ..BrokerAuthSettings::default()
            },
        ))
    }

    #[tokio::test]
    async fn a_hanging_peer_ends_the_call_at_its_limit_not_three_times_it() {
        let info: Handler = Arc::new(|_| Reaction::Answer {
            status: 200,
            body: crate::broker_http::wire::recorded(crate::broker_http::wire::BROKER_INFO).1,
        });
        let server = Standin::start(info).await;
        let mut limits = fast_limits();
        limits.other = Duration::from_millis(400);
        let broker = HttpBroker::new(auth_on(&server.url), admin(), limits, true);
        broker.identity().await.unwrap();

        let addr = server.addr;
        server.stop();
        let hang: Handler = Arc::new(|_| Reaction::Hang);
        let server = Standin::start_at(hang, addr).await;

        let started = Instant::now();
        let error = broker.get("sbx-1").await.err().expect("no answer");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "{elapsed:?} {error:#}"
        );
        server.stop();
    }

    #[tokio::test]
    async fn an_error_that_comes_late_is_still_the_brokers_answer() {
        let handler: Handler = Arc::new(|recorded: &Recorded| {
            if recorded.path == "/api/info" {
                return Reaction::Answer {
                    status: 200,
                    body: crate::broker_http::wire::recorded(crate::broker_http::wire::BROKER_INFO)
                        .1,
                };
            }
            std::thread::sleep(Duration::from_millis(300));
            Reaction::Answer {
                status: 500,
                body: br#"{"error":"the store is busy"}"#.to_vec(),
            }
        });
        let server = Standin::start(handler).await;
        let mut limits = fast_limits();
        limits.other = Duration::from_millis(1200);
        let broker = HttpBroker::new(auth_on(&server.url), admin(), limits, true);
        broker.identity().await.unwrap();
        let before = server.count();
        for _ in 0..2 {
            let error = broker.get("sbx-1").await.err().expect("a refusal");
            let refusal = error
                .downcast_ref::<crate::broker::BrokerError>()
                .unwrap_or_else(|| panic!("the broker answered, yet: {error:#}"));
            assert_eq!(refusal.status, 500);
        }
        assert_eq!(server.count() - before, 2);
        server.stop();
    }
}
