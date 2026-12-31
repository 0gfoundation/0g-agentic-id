use crate::broker::{BrokerApi, Offer, ProviderDirectory};
use crate::broker_http::standin::{Handler, Reaction, Recorded, Standin};
use crate::broker_http::wire::{BROKER_APP, BROKER_SIGNER};
use crate::broker_http::{
    HookLog, ListBroker, Providers, ProvidersHooks, ProvidersSettings, ResolvedApp,
};
use crate::identity::{
    broker_client, BrokerAuthSettings, BrokerAuthenticator, BrokerGate, NowFn, ResolvePeerFn,
    ResolvedPeer,
};
use alloy::primitives::{Address, B256};
use async_trait::async_trait;
use futures::future::BoxFuture;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub(crate) const PIN_A: &str = "aeb4469ccff684abfc7c3e6cc79cd187a915f543556aecd449c28529d80ecdb0";
pub(crate) const PIN_B: &str = "535944fa3947ecab5fbd45b1a222d2d49c032154a17a5c9a452c51c3a88dd5c2";
const CERT_A: &str = include_str!("../../testdata/tls-a.cert.pem");
const KEY_A: &str = include_str!("../../testdata/tls-a.key.pem");
const CERT_B: &str = include_str!("../../testdata/tls-b.cert.pem");
const KEY_B: &str = include_str!("../../testdata/tls-b.key.pem");

struct StaticSpki(B256);

#[async_trait]
impl crate::broker_http::OwnTlsSpki for StaticSpki {
    async fn spki(&self) -> anyhow::Result<B256> {
        Ok(self.0)
    }
    async fn reread_spki(&self) -> anyhow::Result<B256> {
        Ok(self.0)
    }
}

fn broker_info_handler() -> Handler {
    Arc::new(|recorded: &Recorded| {
        if recorded.path == "/api/info" {
            return crate::broker_http::wire::answer_from(crate::broker_http::wire::BROKER_INFO);
        }
        crate::broker_http::wire::answer_from("price list")
    })
}

fn pinned_broker(url: &str, pin: &'static str) -> BrokerAuthenticator {
    let resolve: ResolvePeerFn = Arc::new(move |_app_id: String| {
        let client = broker_client(vec![pin.to_string()]);
        Box::pin(async move {
            Ok(ResolvedPeer {
                signer: BROKER_SIGNER,
                client: client?,
                expires_at: chrono::Utc::now().timestamp() + 240,
            })
        }) as BoxFuture<'static, anyhow::Result<ResolvedPeer>>
    });
    BrokerAuthenticator::new(
        BROKER_APP.into(),
        url.to_string(),
        Some(resolve),
        BrokerGate::production(crate::identity::unix_now_fn()),
        crate::identity::unix_now_fn(),
        BrokerAuthSettings {
            info_timeout: Duration::from_millis(800),
            ..BrokerAuthSettings::default()
        },
    )
}

#[tokio::test]
async fn the_broker_connection_works_when_the_pin_names_the_standins_key() {
    let server = Standin::start_tls(broker_info_handler(), CERT_A, KEY_A).await;
    let broker = crate::broker_http::HttpBroker::new(
        Arc::new(pinned_broker(&server.url, PIN_A)),
        crate::broker_http::wire::admin(),
        crate::broker_http::wire::fast_limits(),
        true,
    );
    let identity = broker.identity().await.unwrap();
    assert_eq!(identity.signer, BROKER_SIGNER);
    assert_eq!(identity.base_url, server.url);
    server.stop();
}

#[tokio::test]
async fn the_broker_connection_with_a_wrong_pin_sees_no_request() {
    let server = Standin::start_tls(broker_info_handler(), CERT_A, KEY_A).await;
    let broker = crate::broker_http::HttpBroker::new(
        Arc::new(pinned_broker(&server.url, PIN_B)),
        crate::broker_http::wire::admin(),
        crate::broker_http::wire::fast_limits(),
        true,
    );
    let error = broker.identity().await.unwrap_err();
    assert!(!error.to_string().is_empty(), "{error:#}");
    assert_eq!(server.count(), 0, "no request reached the stand-in");
    server.stop();
}

const CHAIN_ID: u64 = 16602;
const REGISTRY: Address = Address::repeat_byte(0x79);
const PROV_APP: &str = "prov-app";

fn provider_handler(signer: Address, statement: Vec<u8>) -> Handler {
    let info = crate::broker_http::wire::recorded_call(crate::broker_http::wire::PROVIDER_INFO)
        ["body"]
        .as_str()
        .unwrap()
        .replace("prov-app", PROV_APP)
        .replace(
            "0x0f66762F30c87aF47f0A08c8CC8Cb2D6AA452A66",
            &format!("{signer:#x}"),
        );
    Arc::new(move |recorded: &Recorded| {
        if recorded.path.ends_with("/api/info") {
            return Reaction::Answer {
                status: 200,
                body: info.clone().into_bytes(),
            };
        }
        Reaction::Answer {
            status: 200,
            body: statement.clone(),
        }
    })
}

fn pinned_providers(
    url: &str,
    pin: &'static str,
    signer: Address,
) -> (Arc<Providers>, Arc<HookLog>) {
    let broker = Arc::new(ListBroker::new(vec![Offer {
        app_id: PROV_APP.into(),
        url: url.to_string(),
        listed: true,
        signer: Some(signer),
        snapshots: Vec::new(),
    }]));
    let log = Arc::new(HookLog::default());
    let log_resolve = log.clone();
    let resolve = Arc::new(move |_app_id: String| {
        let log_resolve = log_resolve.clone();
        Box::pin(async move {
            log_resolve.resolves.fetch_add(1, Ordering::SeqCst);
            Ok(ResolvedApp {
                signer,
                registered_at: 1_700_000_000,
                expires_at: chrono::Utc::now().timestamp() + 400,
                pins: vec![pin.to_string()],
            })
        }) as BoxFuture<'static, anyhow::Result<ResolvedApp>>
    });
    let app_info = Arc::new(move |_app_id: String| {
        Box::pin(async move { Ok((1_700_000_000u64, Address::repeat_byte(0x42))) })
            as BoxFuture<'static, anyhow::Result<(u64, Address)>>
    });
    let hooks = ProvidersHooks {
        resolve_app: Some(resolve),
        app_info: Some(app_info),
        own_spki: Arc::new(StaticSpki(B256::repeat_byte(1))),
        now: crate::identity::unix_now_fn(),
    };
    (
        Arc::new(Providers::new(
            broker,
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings::default(),
        )),
        log,
    )
}

fn statement_of(signer: &alloy::signers::local::PrivateKeySigner) -> Vec<u8> {
    let now = chrono::Utc::now().timestamp() as u64;
    crate::mocks::signed_attestor_tls(
        signer,
        CHAIN_ID,
        REGISTRY,
        &[B256::repeat_byte(1)],
        now,
        now + 300,
    )
}

#[tokio::test]
async fn the_provider_connection_works_when_the_pin_names_the_standins_key() {
    let key =
        alloy::signers::local::PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
    let server = Standin::start_tls(
        provider_handler(key.address(), statement_of(&key)),
        CERT_A,
        KEY_A,
    )
    .await;
    let (providers, _log) = pinned_providers(&server.url, PIN_A, key.address());
    providers.check_reports(PROV_APP).await.unwrap();
    server.stop();
}

#[tokio::test]
async fn the_provider_connection_with_a_wrong_pin_sees_no_request() {
    let key =
        alloy::signers::local::PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
    let server = Standin::start_tls(
        provider_handler(key.address(), statement_of(&key)),
        CERT_A,
        KEY_A,
    )
    .await;
    let (providers, _log) = pinned_providers(&server.url, PIN_B, key.address());
    assert!(providers.check_reports(PROV_APP).await.is_err());
    assert_eq!(server.count(), 0, "no request reached the stand-in");
    server.stop();
}

#[allow(unused)]
fn unused_clock() -> (Arc<AtomicI64>, NowFn) {
    let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
    let now: NowFn = {
        let time = time.clone();
        Arc::new(move || time.load(Ordering::SeqCst))
    };
    (time, now)
}
