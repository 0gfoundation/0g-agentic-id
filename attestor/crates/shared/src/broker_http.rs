//! [`crate::broker::BrokerApi`] and [`crate::broker::ProviderDirectory`] over
//! HTTPS, each peer pinned to the TLS key its tapp node attests.

mod broker;
mod providers;
#[cfg(test)]
pub(crate) mod standin;

pub use providers::{
    AppInfoFn, OwnTlsSpki, Providers, ProvidersHooks, ProvidersSettings, ResolveAppFn, ResolvedApp,
};

#[cfg(test)]
pub(crate) use providers::{HookLog, ListBroker};

pub use broker::{BrokerLimits, HttpBroker};

use crate::broker::AccountWay;
use crate::identity::AttestorDiscovery;
use crate::Config;
use std::sync::Arc;

/// The broker of `cfg.sandbox_broker` and the providers it places orders with.
/// Asks nobody: a broker that is down keeps neither api nor worker from
/// starting, and both wait for the deposit provider when they start. Without
/// `attestor` (MOCK_TEE) peers are taken at their word over their plain URLs.
pub fn connect(
    cfg: &Config,
    app_private_key: [u8; 32],
    attestor: Option<Arc<AttestorDiscovery>>,
) -> anyhow::Result<Option<AccountWay>> {
    let Some(broker) = &cfg.sandbox_broker else {
        return Ok(None);
    };
    let url = reqwest::Url::parse(&broker.url)?;
    anyhow::ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "ATTESTOR_SANDBOX_BROKER_URL must carry no credentials, query or fragment"
    );
    if !cfg.mock_tee {
        anyhow::ensure!(
            url.scheme() == "https",
            "ATTESTOR_SANDBOX_BROKER_URL must be https"
        );
    }
    let gate = crate::identity::BrokerGate::production(crate::identity::unix_now_fn());
    let auth = if cfg.mock_tee {
        crate::identity::BrokerAuthenticator::new(
            broker.app_id.clone(),
            broker.url.clone(),
            None,
            gate.clone(),
            crate::identity::unix_now_fn(),
            crate::identity::BrokerAuthSettings::default(),
        )
    } else {
        crate::identity::BrokerAuthenticator::production(
            cfg,
            &broker.app_id,
            &broker.url,
            gate.clone(),
        )?
    };
    let signer = crate::sandbox::AdminSigner::from_priv(app_private_key)?;
    let broker_client: Arc<dyn crate::broker::BrokerApi> =
        Arc::new(crate::broker_http::HttpBroker::new(
            Arc::new(auth),
            crate::sandbox::AdminSigner::from_priv(app_private_key)?,
            crate::broker_http::BrokerLimits::default(),
            !cfg.mock_tee,
        ));
    let providers = crate::broker_http::Providers::new(
        broker_client.clone(),
        cfg.chain_id,
        cfg.tapp_registry_addr,
        provider_hooks(cfg, app_private_key, attestor),
        crate::broker_http::ProvidersSettings::default(),
    )
    .into_shared();
    Ok(Some(AccountWay {
        broker: broker_client,
        providers,
    }))
}

struct MockOwnSpki(alloy::primitives::B256);

#[async_trait::async_trait]
impl crate::broker_http::OwnTlsSpki for MockOwnSpki {
    async fn spki(&self) -> anyhow::Result<alloy::primitives::B256> {
        Ok(self.0)
    }
    async fn reread_spki(&self) -> anyhow::Result<alloy::primitives::B256> {
        Ok(self.0)
    }
}

fn provider_hooks(
    cfg: &Config,
    app_private_key: [u8; 32],
    attestor: Option<Arc<AttestorDiscovery>>,
) -> ProvidersHooks {
    let resolve_app: Option<ResolveAppFn> = (!cfg.mock_tee).then(|| {
        let cfg = cfg.clone();
        let resolve: ResolveAppFn = Arc::new(move |app_id: String| {
            let cfg = cfg.clone();
            Box::pin(async move {
                let resolved = crate::identity::resolve(&cfg, &app_id).await?;
                let (signer, pins, expires_at) = crate::identity::validate_resolved(
                    cfg.chain_id,
                    cfg.tapp_registry_addr,
                    &app_id,
                    &resolved,
                    chrono::Utc::now().timestamp(),
                )?;
                Ok(ResolvedApp {
                    signer,
                    registered_at: resolved.registered_at as u64,
                    expires_at,
                    pins,
                })
            }) as futures::future::BoxFuture<'static, anyhow::Result<ResolvedApp>>
        });
        resolve
    });
    let app_info: Option<AppInfoFn> = (!cfg.mock_tee).then(|| {
        let cfg = cfg.clone();
        let info: AppInfoFn = Arc::new(move |app_id: String| {
            let cfg = cfg.clone();
            Box::pin(async move {
                let provider = crate::identity::identity_provider(
                    cfg.chain_rpc.parse()?,
                    crate::nonce_submit::RPC_TIMEOUT,
                )?;
                let registry =
                    crate::identity::IdentityRegistry::new(cfg.tapp_registry_addr, &provider);
                let app = registry.getAppInfo(app_id).call().await?.info;
                let registered: u64 = app
                    .registeredAt
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("registeredAt out of range"))?;
                Ok((registered, app.owner))
            })
                as futures::future::BoxFuture<
                    'static,
                    anyhow::Result<(u64, alloy::primitives::Address)>,
                >
        });
        info
    });
    let own_spki = match attestor {
        Some(attestor) => attestor as Arc<dyn crate::broker_http::OwnTlsSpki>,
        None => Arc::new(MockOwnSpki(alloy::primitives::keccak256(app_private_key))),
    };
    ProvidersHooks {
        resolve_app,
        app_info,
        own_spki,
        now: crate::identity::unix_now_fn(),
    }
}

#[cfg(test)]
mod connect_tests {
    use crate::broker::BrokerApi;
    use crate::broker_http::connect;
    use crate::broker_http::standin::{Reaction, Standin};
    use crate::Config;
    use std::sync::{Arc, Mutex, OnceLock};

    fn env_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn config(extra: &[(&str, &str)]) -> Config {
        let _guard = env_lock().lock().unwrap();
        std::env::set_var("ATTESTOR_CHAIN_ID", "16602");
        std::env::set_var("ATTESTOR_CHAIN_RPC", "https://rpc.test");
        std::env::set_var(
            "ATTESTOR_AGENTIC_ID_ADDR",
            "0x1111111111111111111111111111111111111111",
        );
        std::env::set_var(
            "ATTESTOR_TAPP_REGISTRY_ADDR",
            "0x7979797979797979797979797979797979797979",
        );
        std::env::set_var("ATTESTOR_STORAGE_INDEXER", "https://indexer.test");
        std::env::set_var("ATTESTOR_DB_URL", "postgres://localhost/test");
        std::env::set_var("ATTESTOR_SANDBOX_PROXY_ADDR", "https://proxy.test");
        std::env::set_var("ATTESTOR_APP_ID", "attestor-app");
        std::env::set_var("MOCK_TEE", "true");
        std::env::remove_var("ATTESTOR_SANDBOX_BROKER_APP_ID");
        std::env::remove_var("ATTESTOR_SANDBOX_BROKER_URL");
        for (key, value) in extra {
            std::env::set_var(key.to_string(), value.to_string());
        }
        let config = Config::from_env().unwrap();
        for (key, _) in extra {
            std::env::remove_var(key.to_string());
        }
        config
    }

    fn cfg_with_broker(mut cfg: Config, url: &str) -> Config {
        cfg.sandbox_broker = Some(crate::config::SandboxBroker {
            app_id: "broker-app".into(),
            url: url.to_string(),
            image_hashes: Default::default(),
        });
        cfg
    }

    fn broker(url: &str, mock_tee: bool) -> Config {
        let cfg = config(&[("MOCK_TEE", if mock_tee { "true" } else { "false" })]);
        cfg_with_broker(cfg, url)
    }

    fn app_private_key() -> [u8; 32] {
        [0x42; 32]
    }

    #[tokio::test]
    async fn connect_without_a_broker_is_none() {
        let cfg = config(&[]);
        assert!(connect(&cfg, app_private_key(), None).unwrap().is_none());
    }

    #[tokio::test]
    async fn connect_refuses_urls_that_cannot_be_pinned() {
        for url in [
            "https://user:pass@broker.test",
            "https://broker.test/?x=1",
            "https://broker.test/#frag",
            "http://broker.test",
        ] {
            let cfg = broker(url, false);
            assert!(connect(&cfg, app_private_key(), None).is_err(), "{url}");
        }
        for url in [
            "https://user:pass@broker.test",
            "https://broker.test/?x=1",
            "https://broker.test/#frag",
        ] {
            let cfg = broker(url, true);
            assert!(connect(&cfg, app_private_key(), None).is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn connect_builds_both_without_asking_anybody() {
        let cfg = broker("http://127.0.0.1:9", true);
        assert!(connect(&cfg, app_private_key(), None).unwrap().is_some());
    }

    #[tokio::test]
    async fn connect_builds_a_working_account_way_in_mock_mode() {
        let handler: crate::broker_http::standin::Handler = Arc::new(|_| {
            Reaction::Answer {
            status: 200,
            body: br#"{"app_id": "broker-app", "signer": "0x0123456789abcdef0123456789abcdef01234567"}"#
                .to_vec(),
        }
        });
        let server = Standin::start(handler).await;
        let cfg = broker(&server.url, true);
        let way = connect(&cfg, app_private_key(), None).unwrap().unwrap();
        let identity = way.broker.identity().await.unwrap();
        assert_eq!(identity.app_id, "broker-app");
        assert_eq!(
            identity.signer,
            "0x0123456789abcdef0123456789abcdef01234567"
                .parse::<alloy::primitives::Address>()
                .unwrap()
        );
        server.stop();
    }
}
