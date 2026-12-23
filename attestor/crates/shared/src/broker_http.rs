//! [`crate::broker::BrokerApi`] and [`crate::broker::ProviderDirectory`] over
//! HTTPS, each peer pinned to the TLS key its tapp node attests.

use crate::broker::AccountWay;
use crate::identity::AttestorDiscovery;
use crate::Config;
use std::sync::Arc;

/// The broker of `cfg.sandbox_broker` and the providers it places orders with.
/// Asks nobody yet: a broker that is down keeps neither api nor worker from
/// starting. Without `attestor` (MOCK_TEE) peers are taken at their word over
/// their plain URLs.
pub fn connect(
    cfg: &Config,
    _app_private_key: [u8; 32],
    _attestor: Option<Arc<AttestorDiscovery>>,
) -> anyhow::Result<Option<AccountWay>> {
    anyhow::ensure!(
        cfg.sandbox_broker.is_none(),
        "this build has no sandbox broker client"
    );
    Ok(None)
}

use crate::broker::{BrokerApi, BrokerError, BrokerIdentity, Offer, Ordered, PayerAccount, Placed};
use crate::identity::{unix_now_fn, BrokerAuthenticator, BrokerGate, BROKER_SILENT};
use crate::retry::RetryPolicy;
use crate::sandbox::{created_container_pubkey, sha256_hex, AdminSigner, SandboxGrant};
use crate::types::{SandboxCreateResponse, SandboxEnvelope, SandboxInfo, SealId};
use alloy::primitives::Address;
use async_trait::async_trait;
use std::collections::BTreeMap;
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

async fn send_with_retry(
    op: &'static str,
    policy: RetryPolicy,
    mut attempt: impl FnMut() -> futures::future::BoxFuture<'static, anyhow::Result<reqwest::Response>>,
) -> anyhow::Result<reqwest::Response> {
    let mut last: Option<anyhow::Error> = None;
    for n in 1..=3u32 {
        let result = attempt().await;
        let retry = match &result {
            Ok(response) => {
                response.status().is_server_error() && policy == RetryPolicy::Idempotent && n < 3
            }
            Err(error) => retryable(error, policy) && n < 3,
        };
        if !retry {
            return match result {
                Ok(response) => Ok(response),
                Err(error) => Err(error.context(op)),
            };
        }
        last = result.err();
        tokio::time::sleep(backoff(n)).await;
    }
    unreachable!("the retry loop returns on its last attempt")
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
        self.auth.gate().check()?;
        let cached = self.auth.authenticated().await?;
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
        let response = send_with_retry(op, policy, move || {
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
                .timeout(timeout)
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
                self.auth.note_no_answer().await;
                return Err(error.context(anyhow::anyhow!(BROKER_SILENT)));
            }
        };
        let status = response.status();
        let body = self.read_body(response, self.limits.body_limit).await?;
        Ok((status, body))
    }

    fn refusal(op: &'static str, status: reqwest::StatusCode, body: &[u8]) -> anyhow::Error {
        BrokerError::parse(op, status.as_u16(), &String::from_utf8_lossy(body)).into()
    }
}

#[async_trait]
impl BrokerApi for HttpBroker {
    async fn identity(&self) -> anyhow::Result<BrokerIdentity> {
        self.auth.identity().await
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
            .map(|order| Ordered {
                sandbox_id: order["id"].as_str().unwrap_or_default().to_string(),
                seal_id: order["labels"]["0g-seal-id"].as_str().and_then(|hex| {
                    let hex = hex.strip_prefix("0x").unwrap_or(hex);
                    (hex.len() == 64 && hex::decode(hex).is_ok())
                        .then(|| SealId::from_slice(&hex::decode(hex).unwrap()))
                }),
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
        Ok(PayerAccount {
            serve: answer["serve"].as_bool().unwrap_or(false),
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
        use base64::Engine as _;
        let msg_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.signed_message_b64.as_bytes())?;
        let canonical: serde_json::Value = serde_json::from_slice(&msg_bytes)?;
        let action = canonical["action"].as_str().unwrap_or_default().to_string();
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
        self.auth.gate().check()?;
        let cached = self.auth.authenticated().await?;
        let url = format!("{}{}", cached.identity.base_url.trim_end_matches('/'), path);
        let method_parsed: reqwest::Method = method
            .parse()
            .map_err(|_| anyhow::anyhow!("unsupported method {method:?}"))?;
        let signature = format!("0x{}", hex::encode(envelope.wallet_signature.as_ref()));
        let wallet = format!("{:#x}", envelope.wallet_address);
        let message = envelope.signed_message_b64.clone();
        let body_bytes = body.map(str::as_bytes).unwrap_or_default().to_vec();
        let client = cached.client.clone();
        let timeout = self.limits.other;
        let response = send_with_retry("relay_grant", RetryPolicy::Strict, move || {
            let mut request = client
                .request(method_parsed.clone(), &url)
                .timeout(timeout)
                .header("X-Wallet-Address", &wallet)
                .header("X-Signed-Message", &message)
                .header("X-Wallet-Signature", &signature);
            if body_bytes.is_empty() {
                request = request.header("Content-Length", "0");
            } else {
                request = request.body(body_bytes.clone());
            }
            Box::pin(async move { request.send().await.map_err(Into::into) })
                as futures::future::BoxFuture<'static, anyhow::Result<reqwest::Response>>
        })
        .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                self.auth.note_no_answer().await;
                return Err(error.context(anyhow::anyhow!(BROKER_SILENT)));
            }
        };
        let status = response.status();
        let body = self.read_body(response, self.limits.relay_limit).await?;
        Ok((status.as_u16(), String::from_utf8_lossy(&body).to_string()))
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
        let answer: Vec<serde_json::Value> = serde_json::from_slice(&raw)?;
        Ok(answer
            .into_iter()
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
pub(crate) mod standin {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Clone, Debug)]
    pub(crate) struct Recorded {
        pub method: String,
        pub path: String,
        pub headers: HashMap<String, String>,
        pub body: Vec<u8>,
    }

    #[derive(Clone)]
    pub(crate) enum Reaction {
        Answer { status: u16, body: Vec<u8> },
        Hang,
        Cut,
        Close,
    }

    pub(crate) type Handler = Arc<dyn Fn(&Recorded) -> Reaction + Send + Sync>;

    pub(crate) struct Standin {
        pub url: String,
        pub addr: std::net::SocketAddr,
        pub requests: Arc<Mutex<Vec<Recorded>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Standin {
        pub(crate) async fn start(handler: Handler) -> Standin {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            Self::serve(listener, handler)
        }

        pub(crate) async fn start_at(handler: Handler, addr: std::net::SocketAddr) -> Standin {
            let listener = loop {
                match TcpListener::bind(addr).await {
                    Ok(listener) => break listener,
                    Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            Self::serve(listener, handler)
        }

        fn serve(listener: TcpListener, handler: Handler) -> Standin {
            let addr = listener.local_addr().unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let task = tokio::spawn(serve_forever(listener, handler, requests.clone()));
            Standin {
                url: format!("http://{addr}"),
                addr,
                requests,
                task,
            }
        }

        pub(crate) fn stop(&self) {
            self.task.abort();
        }

        pub(crate) fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    async fn serve_forever(
        listener: TcpListener,
        handler: Handler,
        requests: Arc<Mutex<Vec<Recorded>>>,
    ) {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let handler = handler.clone();
            let requests = requests.clone();
            tokio::spawn(async move {
                let mut socket = socket;
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let header_end = loop {
                    if let Some(pos) = find_header_end(&buf) {
                        break pos;
                    }
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    if buf.len() > 1024 * 1024 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut parts = request_line.split(' ');
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let content_length: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = buf[header_end..].to_vec();
                while body.len() < content_length {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => body.extend_from_slice(&chunk[..n]),
                    }
                }
                let recorded = Recorded {
                    method,
                    path,
                    headers,
                    body,
                };
                requests.lock().unwrap().push(recorded.clone());
                match handler(&recorded) {
                    Reaction::Answer { status, body } => {
                        let head = format!(
                            "HTTP/1.1 {status} answer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(head.as_bytes()).await;
                        let _ = socket.write_all(&body).await;
                    }
                    Reaction::Cut => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 answer\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort",
                            )
                            .await;
                    }
                    Reaction::Hang => {
                        std::future::pending::<()>().await;
                    }
                    Reaction::Close => {
                        let _ = socket.shutdown().await;
                    }
                }
            });
        }
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    }
}

#[cfg(test)]
mod broker_call_tests {
    use crate::broker::{BrokerApi, BrokerError, BrokerIdentity};
    use crate::broker_http::standin::{Reaction, Recorded, Standin};
    use crate::broker_http::{BrokerLimits, HttpBroker};
    use crate::identity::{BrokerAuthSettings, BrokerAuthenticator, BrokerGate};
    use crate::sandbox::{sha256_hex, AdminSigner, SandboxGrant};
    use crate::types::{SandboxEnvelope, SandboxInfo, SealId};
    use alloy::primitives::{Address, Bytes};
    use base64::Engine as _;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const BROKER_SIGNER: Address = Address::repeat_byte(0xb0);
    const BROKER_APP: &str = "broker-app";

    fn admin() -> AdminSigner {
        AdminSigner::from_priv([0x42; 32]).unwrap()
    }

    fn fast_limits() -> BrokerLimits {
        BrokerLimits {
            connect: Duration::from_millis(300),
            create: Duration::from_millis(400),
            lifecycle: Duration::from_millis(400),
            other: Duration::from_millis(400),
            body_limit: 8 * 1024,
            relay_limit: 64 * 1024,
        }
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
                return Reaction::Answer {
                    status: 200,
                    body: serde_json::json!({
                        "app_id": BROKER_APP,
                        "signer": format!("{BROKER_SIGNER:#x}"),
                    })
                    .to_string()
                    .into_bytes(),
                };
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

    fn placed_body(id: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "state": "started",
            "createdAt": "2026-01-01T00:00:00.000Z",
            "provider_app_id": "provider-app-1",
            "preview_urls": {
                "8080": format!("https://8080-{id}.provider.test"),
                "not-a-port": "https://not-a-port.provider.test",
            },
            "env": {},
        })
    }

    fn payer() -> Address {
        Address::repeat_byte(0x11)
    }

    fn attestor_identity() -> crate::identity::SandboxServiceIdentity {
        crate::identity::SandboxServiceIdentity {
            provider: Address::repeat_byte(0x9a),
            chain_id: 16602,
            registry_address: Address::repeat_byte(0x11),
            app_id: "sandbox-test".into(),
            registered_at: 100,
            expires_at: i64::MAX,
        }
    }

    fn placed_with_certificate(id: &str, seal: SealId) -> serde_json::Value {
        let provider = alloy::signers::local::PrivateKeySigner::from_bytes(
            &alloy::primitives::B256::repeat_byte(0x55),
        )
        .unwrap();
        let key = [0x02; 33];
        let certificate = crate::mocks::signed_certificate(
            &provider,
            &attestor_identity(),
            seal,
            &key,
            alloy::primitives::B256::repeat_byte(0x11),
            1_700_000_000,
        );
        let mut body = placed_body(id);
        body["env"] = serde_json::json!({
            "SANDBOX_SEAL_ATTESTATION": serde_json::to_string(&certificate).unwrap(),
        });
        body
    }

    #[tokio::test]
    async fn a_create_posts_the_signed_body_to_on_behalf_of_and_parses_the_placed_answer() {
        let seal = SealId::repeat_byte(0xaa);
        let inner = info_handler(Arc::new(|recorded: &Recorded| {
            answer(
                200,
                placed_with_certificate("placed-1", SealId::repeat_byte(0xaa)),
            )
        }));
        let (broker, server) = broker_fixture(inner).await;
        let body = serde_json::json!({
            "snapshot": "agentic-1",
            "env": {"SEAL_BOOT_TICKET": "secret-ticket-value", "SEAL_SECRET_ENV": "sealed-key"},
            "publicPorts": [8080],
            "seal_id": hex::encode(SealId::repeat_byte(0xaa).as_slice()),
            "sealed": true,
        });
        let placed = broker.create(seal, payer(), &body).await.unwrap();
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
        assert_eq!(placed.sandbox.id, "placed-1");
        assert_eq!(placed.sandbox.state.as_deref(), Some("started"));
        assert_eq!(
            placed.sandbox.created_at.as_deref(),
            Some("2026-01-01T00:00:00.000Z")
        );
        assert_eq!(
            placed.sandbox.container_pubkey.as_deref(),
            Some(&[0x02; 33][..])
        );
        assert_eq!(placed.provider_app_id, "provider-app-1");
        assert_eq!(
            placed.preview_urls,
            std::collections::BTreeMap::from([(
                8080,
                "https://8080-placed-1.provider.test".to_string()
            )])
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_create_answer_without_an_id_or_a_provider_app_id_is_a_plain_error() {
        for missing in ["id", "provider_app_id"] {
            let inner = info_handler(Arc::new(move |_: &Recorded| {
                let mut body = placed_body("placed-1");
                body[missing] = serde_json::Value::String(String::new());
                answer(200, body)
            }));
            let (broker, server) = broker_fixture(inner).await;
            let error = broker
                .create(SealId::repeat_byte(0xaa), payer(), &serde_json::json!({}))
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
    async fn a_refused_create_comes_back_as_the_brokers_error() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(
                403,
                serde_json::json!({"error": "no_grant", "action": "create"}),
            )
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(SealId::repeat_byte(0xaa), payer(), &serde_json::json!({}))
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
            let inner = info_handler(Arc::new(move |_: &Recorded| {
                answer(200, serde_json::json!({}))
            }));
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
            answer(409, serde_json::json!({"error": "order_in_progress"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.start("sb-1").await.unwrap_err();
        let refused = error.downcast_ref::<BrokerError>().expect("BrokerError");
        assert_eq!(
            (refused.op, refused.status, refused.code.as_str()),
            ("start", 409, "order_in_progress")
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_delete_accepts_200_202_and_a_not_found() {
        for status in [200, 202, 404] {
            let inner = info_handler(Arc::new(move |_: &Recorded| {
                if status == 404 {
                    answer(404, serde_json::json!({"error": "not_found"}))
                } else {
                    answer(status, serde_json::json!({"id": "sb-1"}))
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
            answer(404, serde_json::json!({"error": "not_found"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        assert!(broker.get("sb-1").await.unwrap().is_none());
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(
                200,
                serde_json::json!({"id": "sb-1", "state": "stopped", "desiredState": "started"}),
            )
        }));
        let (broker, server) = broker_fixture(inner).await;
        let read = broker.get("sb-1").await.unwrap().unwrap();
        assert_eq!(read.id, "sb-1");
        assert_eq!(read.state, "stopped");
        assert_eq!(read.desired_state.as_deref(), Some("started"));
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
        let seal = SealId::repeat_byte(0x33);
        let inner = info_handler(Arc::new(move |_: &Recorded| {
            answer(
                200,
                serde_json::json!([
                    {"id": "sb-1", "labels": {"0g-seal-id": hex::encode(seal.as_slice())}},
                    {"id": "sb-2", "labels": {"0g-seal-id": "no-hex"}},
                    {"id": "sb-3", "labels": {}},
                    {"id": "sb-4"},
                ]),
            )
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
                    sandbox_id: "sb-1".into(),
                    seal_id: Some(seal),
                },
                crate::broker::Ordered {
                    sandbox_id: "sb-2".into(),
                    seal_id: None,
                },
                crate::broker::Ordered {
                    sandbox_id: "sb-3".into(),
                    seal_id: None,
                },
                crate::broker::Ordered {
                    sandbox_id: "sb-4".into(),
                    seal_id: None,
                },
            ]
        );
        server.stop();
    }

    #[tokio::test]
    async fn payer_account_reads_the_answer() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(
                200,
                serde_json::json!({"serve": true, "reason": "", "left_micros": 5000000}),
            )
        }));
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
                left_micros: Some(5000000),
            }
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_grant_is_read_for_the_owner_and_this_attestor() {
        let grant = serde_json::json!({
            "owner": format!("{:#x}", payer()),
            "grantee": format!("{:#x}", admin().address()),
            "actions": ["create", "start", "stop", "delete"],
            "valid_until": 4102444800i64,
            "created_at": 1700000000,
            "app_id": BROKER_APP,
        });
        let inner = info_handler(Arc::new(move |_: &Recorded| answer(200, grant.clone())));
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
                owner: format!("{:#x}", payer()),
                grantee: format!("{:#x}", admin().address()),
                actions: vec![
                    "create".into(),
                    "start".into(),
                    "stop".into(),
                    "delete".into()
                ],
                valid_until: 4102444800,
                created_at: 1700000000,
            })
        );
        server.stop();

        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(404, serde_json::json!({"error": "no grant"}))
        }));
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
        let listings = serde_json::json!([
            {"app_id": "prov-1", "url": "https://prov-1.test", "signer": format!("{:#x}", Address::repeat_byte(0x9a)), "state": "listed"},
            {"app_id": "", "url": "https://empty.test", "state": "listed"},
            {"url": "https://no-app.test", "state": "listed"},
            {"app_id": "prov-2", "url": "http://plain.test", "state": "listed"},
            {"app_id": "prov-3", "url": "https://prov-3.test", "signer": "", "state": "stopped"},
            {"app_id": "prov-4", "url": "https://prov-4.test", "state": "suspended", "signer": format!("{:#x}", Address::repeat_byte(0x9c))},
        ]);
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
                    app_id: "prov-1".into(),
                    url: "https://prov-1.test".into(),
                    listed: true,
                    signer: Some(Address::repeat_byte(0x9a)),
                },
                crate::broker::Offer {
                    app_id: "prov-3".into(),
                    url: "https://prov-3.test".into(),
                    listed: false,
                    signer: None,
                },
                crate::broker::Offer {
                    app_id: "prov-4".into(),
                    url: "https://prov-4.test".into(),
                    listed: false,
                    signer: Some(Address::repeat_byte(0x9c)),
                },
            ]
        );
        server.stop();
    }

    fn owner_envelope(action: &str) -> SandboxEnvelope {
        let canonical = serde_json::json!({
            "action": action,
            "expires_at": chrono::Utc::now().timestamp() + 240,
            "nonce": "0123456789abcdef0123456789abcdef",
            "payload": {"actions": ["create"], "valid_until": 4102444800i64},
            "provider": format!("{BROKER_SIGNER:#x}"),
            "resource_id": "",
        });
        let msg_bytes = serde_json::to_vec(&canonical).unwrap();
        let signer = alloy::signers::local::PrivateKeySigner::from_bytes(
            &alloy::primitives::B256::repeat_byte(0x77),
        )
        .unwrap();
        let digest = crate::sandbox::eip191_digest(&msg_bytes);
        let owner_key: [u8; 32] = [0x77; 32];
        let sk = k256::ecdsa::SigningKey::from_bytes((&owner_key).into()).unwrap();
        let (sig, rec_id) = sk.sign_prehash_recoverable(&digest).unwrap();
        let mut sig65 = [0u8; 65];
        sig65[..64].copy_from_slice(&sig.to_bytes());
        sig65[64] = rec_id.to_byte() + 27;
        let _ = signer;
        SandboxEnvelope {
            wallet_address: signer.address(),
            signed_message_b64: base64::engine::general_purpose::STANDARD.encode(&msg_bytes),
            wallet_signature: Bytes::from(sig65.to_vec()),
        }
    }

    #[tokio::test]
    async fn relay_grant_forwards_the_owners_headers_and_body_byte_for_byte() {
        let envelope = owner_envelope("POST:/api/grants");
        let body = r#"{"actions":["create"],"valid_until":4102444800}"#;
        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Answer {
            status: 201,
            body: b"created".to_vec(),
        }));
        let (broker, server) = broker_fixture(inner).await;
        let (status, answer) = broker
            .relay_grant(&envelope, Some(body), false)
            .await
            .unwrap();
        assert_eq!(status, 201);
        assert_eq!(answer, "created");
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
        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Answer {
            status: 200,
            body: b"gone".to_vec(),
        }));
        let (broker, server) = broker_fixture(inner).await;
        let (status, answer) = broker.relay_grant(&envelope, None, true).await.unwrap();
        assert_eq!((status, answer.as_str()), (200, "gone"));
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
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(200, placed_body("placed-9"))
        }));
        let (broker, server) = broker_fixture(inner).await;
        broker.identity().await.unwrap();
        server.stop();
        let addr = server.addr;
        let call = tokio::spawn(async move {
            broker
                .create(SealId::repeat_byte(0xaa), payer(), &serde_json::json!({}))
                .await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let handler = info_handler(Arc::new(|_: &Recorded| {
            answer(200, placed_body("placed-9"))
        }));
        let server = Standin::start_at(handler, addr).await;
        let placed = call.await.unwrap().unwrap();
        assert_eq!(placed.sandbox.id, "placed-9");
        assert_eq!(
            server.count(),
            1,
            "one order, the third attempt is the first that lands"
        );
        server.stop();
    }

    #[tokio::test]
    async fn an_answered_five_hundred_is_not_resent_for_a_create() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(500, serde_json::json!({"error": "internal"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker
            .create(SealId::repeat_byte(0xaa), payer(), &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_some(), "{error:#}");
        assert_eq!(server.count(), 2, "/api/info and one create");
        server.stop();
    }

    #[tokio::test]
    async fn an_idempotent_delete_retries_an_answered_five_hundred_with_a_new_signature() {
        let inner = info_handler(Arc::new(|_: &Recorded| {
            answer(500, serde_json::json!({"error": "internal"}))
        }));
        let (broker, server) = broker_fixture(inner).await;
        let error = broker.delete("sb-1").await.unwrap_err();
        assert!(error.downcast_ref::<BrokerError>().is_some(), "{error:#}");
        let requests = server.requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            1 + 3,
            "one /api/info and three delete attempts"
        );
        let nonces: Vec<String> = requests[1..]
            .iter()
            .map(|recorded| {
                check_signature(
                    recorded,
                    admin().address(),
                    "DELETE:/api/sandbox/sb-1",
                    &[],
                    BROKER_SIGNER,
                )
            })
            .collect();
        assert_eq!(nonces.len(), 3);
        assert_eq!(
            nonces
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3,
            "every attempt signs anew"
        );
        server.stop();
    }

    #[tokio::test]
    async fn a_slow_answer_ends_at_its_request_limit_and_opens_the_silent_window() {
        let inner = info_handler(Arc::new(|_: &Recorded| Reaction::Hang));
        let (broker, server) = broker_fixture(inner).await;
        let started = Instant::now();
        let error = broker
            .create(SealId::repeat_byte(0xaa), payer(), &serde_json::json!({}))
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
            .create(SealId::repeat_byte(0xaa), payer(), &serde_json::json!({}))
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
            .create(SealId::repeat_byte(0xaa), payer(), &serde_json::json!({}))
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
            .create(SealId::repeat_byte(0xaa), payer(), &secret_body)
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
            .create(SealId::repeat_byte(0xaa), payer(), &secret_body)
            .await
            .unwrap_err();
        let text = format!("{error:#}");
        assert!(!text.contains("ticket-abc-123"), "{text}");
        assert!(!text.contains("sealed-key-xyz"), "{text}");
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
}
