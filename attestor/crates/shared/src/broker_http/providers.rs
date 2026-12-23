#[cfg(test)]
pub(crate) struct HookLog {
    pub(crate) resolves: std::sync::atomic::AtomicUsize,
    pub(crate) info_reads: std::sync::atomic::AtomicUsize,
}

impl Default for HookLog {
    fn default() -> Self {
        Self {
            resolves: std::sync::atomic::AtomicUsize::new(0),
            info_reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[cfg(test)]
pub(crate) struct ListBroker {
    offers: std::sync::Mutex<Vec<crate::broker::Offer>>,
    pub(crate) lists: std::sync::atomic::AtomicUsize,
    pub(crate) down: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl ListBroker {
    pub(crate) fn new(offers: Vec<crate::broker::Offer>) -> Self {
        Self {
            offers: std::sync::Mutex::new(offers),
            lists: std::sync::atomic::AtomicUsize::new(0),
            down: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn set_offers(&self, offers: Vec<crate::broker::Offer>) {
        *self.offers.lock().unwrap() = offers;
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl crate::broker::BrokerApi for ListBroker {
    async fn identity(&self) -> anyhow::Result<crate::broker::BrokerIdentity> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn create(
        &self,
        _seal_id: crate::types::SealId,
        _payer: alloy::primitives::Address,
        _body: &serde_json::Value,
    ) -> anyhow::Result<crate::broker::Placed> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn start(&self, _id: &str) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn stop(&self, _id: &str) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn delete(&self, _id: &str) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn get(&self, _id: &str) -> anyhow::Result<Option<crate::types::SandboxInfo>> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn ordered_for(
        &self,
        _payer: alloy::primitives::Address,
    ) -> anyhow::Result<Vec<crate::broker::Ordered>> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn payer_account(
        &self,
        _payer: alloy::primitives::Address,
    ) -> anyhow::Result<crate::broker::PayerAccount> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn grant(
        &self,
        _owner: alloy::primitives::Address,
    ) -> anyhow::Result<Option<crate::sandbox::SandboxGrant>> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn relay_grant(
        &self,
        _envelope: &crate::types::SandboxEnvelope,
        _body: Option<&str>,
        _revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn offers(&self) -> anyhow::Result<Vec<crate::broker::Offer>> {
        use std::sync::atomic::Ordering;
        anyhow::ensure!(!self.down.load(Ordering::SeqCst), "no list");
        self.lists.fetch_add(1, Ordering::SeqCst);
        Ok(self.offers.lock().unwrap().clone())
    }
}

#[cfg(test)]
mod providers_tests {
    use crate::broker::{BrokerApi, Offer, ProviderDirectory};
    use crate::broker_http::standin::{Reaction, Standin};
    use crate::broker_http::{
        HookLog, ListBroker, OwnTlsSpki, Providers, ProvidersHooks, ProvidersSettings, ResolvedApp,
    };
    use crate::identity::NowFn;
    use crate::types::SealId;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const CHAIN_ID: u64 = 16602;
    const REGISTRY: Address = Address::repeat_byte(0x79);

    fn movable_clock() -> (Arc<AtomicI64>, NowFn) {
        let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let time = time.clone();
            Arc::new(move || time.load(Ordering::SeqCst))
        };
        (time, now)
    }

    fn provider_key(byte: u8) -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(byte)).unwrap()
    }

    fn statement_body(key: &PrivateKeySigner, lease: u64) -> Vec<u8> {
        let now = chrono::Utc::now().timestamp() as u64;
        crate::mocks::signed_attestor_tls(
            key,
            CHAIN_ID,
            REGISTRY,
            &[B256::repeat_byte(1)],
            now,
            now + lease,
        )
    }

    fn info_body(app_id: &str, signer: Address) -> Vec<u8> {
        serde_json::json!({"app_id": app_id, "signer": format!("{signer:#x}")})
            .to_string()
            .into_bytes()
    }

    enum Serve {
        Statement(u64),
        None,
        Hang,
    }

    async fn provider_server(app_id: &str, key: PrivateKeySigner, serve: Serve) -> Standin {
        let app = app_id.to_string();
        let handler: crate::broker_http::standin::Handler = Arc::new(move |recorded| {
            if recorded.path.ends_with("/api/info") {
                return Reaction::Answer {
                    status: 200,
                    body: info_body(&app, key.address()),
                };
            }
            if recorded.path.ends_with("/api/attestor-tls") {
                return match serve {
                    Serve::Statement(lease) => Reaction::Answer {
                        status: 200,
                        body: statement_body(&key, lease),
                    },
                    Serve::None => Reaction::Answer {
                        status: 404,
                        body: b"no statement".to_vec(),
                    },
                    Serve::Hang => Reaction::Hang,
                };
            }
            Reaction::Answer {
                status: 404,
                body: b"unseen route".to_vec(),
            }
        });
        Standin::start(handler).await
    }

    struct StaticSpki(B256);

    #[async_trait]
    impl OwnTlsSpki for StaticSpki {
        async fn spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
        async fn reread_spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
    }

    fn offer(app_id: &str, signer: Address, url: String, listed: bool) -> Offer {
        Offer {
            app_id: app_id.into(),
            url,
            listed,
            signer: Some(signer),
        }
    }

    struct Fixture {
        providers: Arc<Providers>,
        broker: Arc<ListBroker>,
        log: Arc<HookLog>,
        clock: Arc<AtomicI64>,
    }

    async fn fixture(offers: Vec<Offer>, apps: Vec<(&str, Address)>) -> Fixture {
        let broker = Arc::new(ListBroker::new(offers));
        let log = Arc::new(HookLog::default());
        let (clock, now) = movable_clock();
        let log_resolve = log.clone();
        let app_map: HashMap<String, Address> = apps
            .iter()
            .map(|(app, signer)| (app.to_string(), *signer))
            .collect();
        let resolve = Arc::new(move |app_id: String| {
            let log_resolve = log_resolve.clone();
            let app_map = app_map.clone();
            Box::pin(async move {
                log_resolve.resolves.fetch_add(1, Ordering::SeqCst);
                let signer = *app_map
                    .get(&app_id)
                    .ok_or_else(|| anyhow::anyhow!("no app {app_id}"))?;
                Ok(ResolvedApp {
                    signer,
                    registered_at: 1_700_000_000,
                    expires_at: chrono::Utc::now().timestamp() + 400,
                    pins: Vec::new(),
                })
            })
        });
        let log_info = log.clone();
        let app_info = Arc::new(move |_app_id: String| {
            let log_info = log_info.clone();
            Box::pin(async move {
                log_info.info_reads.fetch_add(1, Ordering::SeqCst);
                Ok((1_700_000_000u64, Address::repeat_byte(0x42)))
            })
        });
        let hooks = ProvidersHooks {
            resolve_app: Some(resolve),
            app_info: Some(app_info),
            own_spki: Arc::new(StaticSpki(B256::repeat_byte(1))),
            now,
        };
        let providers = Arc::new(Providers::new(
            broker.clone(),
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings {
                check_timeout: Duration::from_millis(300),
                ready_budget: Duration::from_millis(600),
                info_timeout: Duration::from_millis(300),
                fetch_timeout: Duration::from_millis(300),
                ..ProvidersSettings::default()
            },
        ));
        Fixture {
            providers,
            broker,
            log,
            clock,
        }
    }

    fn fetches(server: &Standin) -> usize {
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/api/attestor-tls"))
            .count()
    }

    #[tokio::test]
    async fn two_providers_one_hangs_and_the_others_statement_is_answered_at_once() {
        let key_a = provider_key(0x55);
        let key_b = provider_key(0x56);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let server_b = provider_server("app-b", key_b.clone(), Serve::Hang).await;
        let offers = vec![
            offer("app-a", key_a.address(), server_a.url.clone(), true),
            offer("app-b", key_b.address(), server_b.url.clone(), true),
        ];
        let f = fixture(offers, vec![("app-a", key_a.address()), ("app-b", key_b.address())]).await;

        let hanging = {
            let providers = f.providers.clone();
            tokio::spawn(async move { providers.attestor_tls_statement(key_b.address()).await })
        };
        let started = Instant::now();
        let statement = f
            .providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1), "{started:?}");
        assert_eq!(
            statement.as_ref(),
            statement_body(&key_a, 300).as_slice()
        );
        assert_eq!(
            hanging.await.unwrap(),
            Err(crate::attestor_tls::RelayError::Unavailable)
        );
        let statement = f
            .providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        assert_eq!(statement.as_ref(), statement_body(&key_a, 300).as_slice());
        assert_eq!(fetches(&server_a), 1, "the second answer comes from the cache");
        server_a.stop();
        server_b.stop();
    }

    #[tokio::test]
    async fn an_address_nobody_lists_costs_one_list_request_and_no_resolve() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let offers = vec![offer("app-a", key_a.address(), server_a.url.clone(), true)];
        let f = fixture(offers, vec![("app-a", key_a.address())]).await;
        let nobody = Address::repeat_byte(0x66);
        for _ in 0..200 {
            assert_eq!(
                f.providers.attestor_tls_statement(nobody).await,
                Err(crate::attestor_tls::RelayError::UnknownProvider)
            );
        }
        assert_eq!(f.broker.lists.load(Ordering::SeqCst), 1);
        assert_eq!(f.log.resolves.load(Ordering::SeqCst), 0);
        server_a.stop();
    }

    #[tokio::test]
    async fn an_entry_that_lies_about_its_signer_is_unknown() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let liar = Address::repeat_byte(0x66);
        let offers = vec![offer("app-a", liar, server_a.url.clone(), true)];
        let f = fixture(offers, vec![("app-a", key_a.address())]).await;
        assert_eq!(
            f.providers.attestor_tls_statement(liar).await,
            Err(crate::attestor_tls::RelayError::UnknownProvider)
        );
        assert_eq!(f.log.resolves.load(Ordering::SeqCst), 1);
        for _ in 0..5 {
            assert_eq!(
                f.providers.attestor_tls_statement(liar).await,
                Err(crate::attestor_tls::RelayError::UnknownProvider)
            );
        }
        assert_eq!(f.broker.lists.load(Ordering::SeqCst), 1);
        server_a.stop();
    }

    #[tokio::test]
    async fn a_provider_whose_url_changes_is_asked_there() {
        let key_a = provider_key(0x55);
        let server_1 = provider_server("app-a", key_a.clone(), Serve::Statement(61)).await;
        let offers = vec![offer("app-a", key_a.address(), server_1.url.clone(), true)];
        let f = fixture(offers, vec![("app-a", key_a.address())]).await;
        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        assert_eq!(fetches(&server_1), 1);

        let server_2 = provider_server("app-a", key_a.clone(), Serve::Statement(61)).await;
        f.broker
            .set_offers(vec![offer("app-a", key_a.address(), server_2.url.clone(), true)]);
        f.clock.fetch_add(61, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        assert_eq!(fetches(&server_2), 1, "the new URL is taken");
        assert_eq!(fetches(&server_1), 1);
        server_1.stop();
        server_2.stop();
    }

    #[tokio::test]
    async fn a_broker_that_is_down_keeps_a_warm_cache_and_costs_a_cold_one() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let offers = vec![offer("app-a", key_a.address(), server_a.url.clone(), true)];
        let f = fixture(offers, vec![("app-a", key_a.address())]).await;
        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        f.broker.down.store(true, Ordering::SeqCst);
        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        assert_eq!(
            f.providers
                .attestor_tls_statement(Address::repeat_byte(0x77))
                .await,
            Err(crate::attestor_tls::RelayError::Unavailable)
        );
        server_a.stop();
    }

    #[tokio::test]
    async fn ready_names_the_fourth_provider_within_the_limit() {
        let key = |byte: u8| provider_key(byte);
        let no_statement = provider_server("app-a", key(0x55), Serve::None).await;
        let hangs = provider_server("app-b", key(0x56), Serve::Hang).await;
        let stopped = provider_server("app-c", key(0x57), Serve::None).await;
        let good = provider_server("app-d", key(0x58), Serve::Statement(300)).await;
        let offers = vec![
            offer("app-a", key(0x55).address(), no_statement.url.clone(), true),
            offer("app-b", key(0x56).address(), hangs.url.clone(), true),
            offer("app-c", key(0x57).address(), stopped.url.clone(), false),
            offer("app-d", key(0x58).address(), good.url.clone(), true),
        ];
        let apps = vec![
            ("app-a", key(0x55).address()),
            ("app-b", key(0x56).address()),
            ("app-c", key(0x57).address()),
            ("app-d", key(0x58).address()),
        ];
        let f = fixture(offers, apps).await;
        let started = Instant::now();
        assert_eq!(f.providers.ready().await.unwrap(), vec!["app-d".to_string()]);
        assert!(started.elapsed() < Duration::from_secs(3), "{started:?}");
        assert_eq!(f.providers.ready().await.unwrap(), vec!["app-d".to_string()]);
        assert_eq!(fetches(&good), 1, "a fresh check is not repeated");
        f.providers.check_reports("app-d").await.unwrap();
        assert_eq!(fetches(&good), 2, "check_reports asks every time");
        no_statement.stop();
        hangs.stop();
        stopped.stop();
        good.stop();
    }

    #[tokio::test]
    async fn ready_without_a_list_is_an_error() {
        let key_a = provider_key(0x55);
        let f = fixture(Vec::new(), vec![("app-a", key_a.address())]).await;
        f.broker.down.store(true, Ordering::SeqCst);
        assert!(f.providers.ready().await.is_err());
    }

    #[tokio::test]
    async fn a_provider_that_registered_again_names_no_certificate_signer() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let offers = vec![offer("app-a", key_a.address(), server_a.url.clone(), true)];
        let broker = Arc::new(ListBroker::new(offers));
        let log = Arc::new(HookLog::default());
        let (clock, now) = movable_clock();
        let log_resolve = log.clone();
        let resolve = Arc::new(move |_app_id: String| {
            let log_resolve = log_resolve.clone();
            Box::pin(async move {
                log_resolve.resolves.fetch_add(1, Ordering::SeqCst);
                Ok(ResolvedApp {
                    signer: key_a.address(),
                    registered_at: 1_700_000_000,
                    expires_at: chrono::Utc::now().timestamp() + 400,
                    pins: Vec::new(),
                })
            })
        });
        let log_info = log.clone();
        let app_info = Arc::new(move |_app_id: String| {
            let log_info = log_info.clone();
            Box::pin(async move {
                let reads = log_info.info_reads.fetch_add(1, Ordering::SeqCst) + 1;
                Ok((
                    if reads <= 1 { 1_700_000_000u64 } else { 1_700_000_001 },
                    Address::repeat_byte(0x42),
                ))
            })
        });
        let hooks = ProvidersHooks {
            resolve_app: Some(resolve),
            app_info: Some(app_info),
            own_spki: Arc::new(StaticSpki(B256::repeat_byte(1))),
            now,
        };
        let providers = Providers::new(
            broker,
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings::default(),
        );
        let error = providers.issuer("app-a").await.unwrap_err();
        assert!(
            error.to_string().contains("registration"),
            "{error:#}"
        );
        assert_eq!(log.info_reads.load(Ordering::SeqCst), 2);
        assert_eq!(log.resolves.load(Ordering::SeqCst), 1);
        server_a.stop();
    }

    #[tokio::test]
    async fn an_issuer_is_read_once_and_cached_until_its_lease_ends() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let offers = vec![offer("app-a", key_a.address(), server_a.url.clone(), true)];
        let f = fixture(offers, vec![("app-a", key_a.address())]).await;
        let providers = f.providers.clone();
        let mut calls = Vec::new();
        for _ in 0..20 {
            let providers = providers.clone();
            calls.push(tokio::spawn(async move { providers.issuer("app-a").await }));
        }
        for call in calls {
            let identity = call.await.unwrap().unwrap();
            assert_eq!(identity.provider, key_a.address());
            assert_eq!(identity.app_id, "app-a");
            assert_eq!(identity.registered_at, 1_700_000_000);
        }
        assert_eq!(f.log.resolves.load(Ordering::SeqCst), 1);
        assert_eq!(f.log.info_reads.load(Ordering::SeqCst), 2);
        f.clock.fetch_add(397, Ordering::SeqCst);
        f.providers.issuer("app-a").await.unwrap();
        assert_eq!(f.log.resolves.load(Ordering::SeqCst), 2);
        server_a.stop();
    }
}
