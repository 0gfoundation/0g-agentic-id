use crate::attestor_tls::{check_source, AttestorTlsRelay, RelayError, StatementSource};
use crate::broker::{BrokerApi, Offer, ProviderDirectory};
use crate::identity::{broker_client, AttestorDiscovery, NowFn, SandboxServiceIdentity};
use alloy::primitives::{Address, Bytes, B256};
use async_trait::async_trait;
use futures::future::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub struct ResolvedApp {
    pub signer: Address,
    pub registered_at: u64,
    pub expires_at: i64,
    pub pins: Vec<String>,
}

pub type ResolveAppFn =
    Arc<dyn Fn(String) -> BoxFuture<'static, anyhow::Result<ResolvedApp>> + Send + Sync>;

pub type AppInfoFn =
    Arc<dyn Fn(String) -> BoxFuture<'static, anyhow::Result<(u64, Address)>> + Send + Sync>;

#[async_trait]
pub trait OwnTlsSpki: Send + Sync {
    async fn spki(&self) -> anyhow::Result<B256>;
    async fn reread_spki(&self) -> anyhow::Result<B256>;
}

#[async_trait]
impl OwnTlsSpki for AttestorDiscovery {
    async fn spki(&self) -> anyhow::Result<B256> {
        self.tls_spki_sha256().await
    }
    async fn reread_spki(&self) -> anyhow::Result<B256> {
        self.reread_tls_spki_sha256().await
    }
}

pub struct ProvidersHooks {
    pub resolve_app: Option<ResolveAppFn>,
    pub app_info: Option<AppInfoFn>,
    pub own_spki: Arc<dyn OwnTlsSpki>,
    pub now: NowFn,
}

pub struct ProvidersSettings {
    pub identity_margin_secs: i64,
    pub background_margin_secs: i64,
    pub offers_ttl_secs: i64,
    pub unknown_addr_ttl_secs: i64,
    pub ready_stale_secs: i64,
    pub ready_retry_secs: i64,
    pub ready_budget: Duration,
    pub check_timeout: Duration,
    pub info_timeout: Duration,
    pub fetch_timeout: Duration,
    pub lookup_cap: Duration,
    pub down_retry_secs: i64,
    pub provider_drop_secs: i64,
}

impl Default for ProvidersSettings {
    fn default() -> Self {
        Self {
            identity_margin_secs: 5,
            background_margin_secs: 30,
            offers_ttl_secs: 60,
            unknown_addr_ttl_secs: 10,
            ready_stale_secs: 300,
            ready_retry_secs: 60,
            ready_budget: Duration::from_secs(10),
            check_timeout: Duration::from_secs(10),
            info_timeout: Duration::from_secs(20),
            fetch_timeout: Duration::from_secs(10),
            lookup_cap: Duration::from_secs(20),
            down_retry_secs: 10,
            provider_drop_secs: 3600,
        }
    }
}

#[derive(Clone)]
struct CachedIdentity {
    signer: Address,
    registered_at: u64,
    expires_at: i64,
    pins: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
struct ConnectionKey {
    signer: Address,
    pins: Vec<String>,
    url: String,
}

#[derive(Clone)]
struct CachedConnection {
    key: ConnectionKey,
    client: reqwest::Client,
}

struct CheckState {
    last_ok: Option<i64>,
    last_fail: Option<i64>,
    last_fail_cause: Option<String>,
}

impl CheckState {
    fn new() -> Self {
        Self {
            last_ok: None,
            last_fail: None,
            last_fail_cause: None,
        }
    }
}

struct Lament {
    cause: Mutex<Option<(String, i64)>>,
    quiet_secs: i64,
    #[cfg(test)]
    warns: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    infos: std::sync::atomic::AtomicUsize,
}

impl Lament {
    fn new(quiet_secs: i64) -> Self {
        Self {
            cause: Mutex::new(None),
            quiet_secs,
            #[cfg(test)]
            warns: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            infos: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn failing(&self, thing: &str, cause: &str, at: i64) {
        let mut state = self.cause.lock().unwrap();
        let print = match state.as_ref() {
            None => true,
            Some((printed_cause, printed_at)) => {
                printed_cause != cause || at - printed_at >= self.quiet_secs
            }
        };
        if print {
            tracing::warn!(thing, cause, "provider round: {} fails: {}", thing, cause);
            #[cfg(test)]
            self.warns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *state = Some((cause.to_string(), at));
        }
    }

    fn recovered(&self, thing: &str) {
        let mut state = self.cause.lock().unwrap();
        if state.is_some() {
            tracing::info!(thing, "provider round: {} works again", thing);
            #[cfg(test)]
            self.infos.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *state = None;
        }
    }
}

#[derive(Clone)]
struct Known {
    app_id: String,
    url: String,
    at: i64,
}

enum OffersMissing {
    Unavailable,
}

struct ProviderState {
    app_id: String,
    url: Mutex<Option<String>>,
    identity: Mutex<Option<CachedIdentity>>,
    identity_flight: crate::identity::SingleFlight<CachedIdentity>,
    connection: Mutex<Option<CachedConnection>>,
    connection_flight: crate::identity::SingleFlight<CachedConnection>,
    checks: Mutex<CheckState>,
    check_lament: Lament,
    checks_flight: crate::identity::SingleFlight<()>,
    lookup_failed_at: Mutex<i64>,
    last_used: Mutex<i64>,
    relay: AttestorTlsRelay,
}

struct Inner {
    broker: Arc<dyn BrokerApi>,
    chain_id: u64,
    registry_address: Address,
    hooks: ProvidersHooks,
    settings: ProvidersSettings,
    states: Mutex<HashMap<String, Arc<ProviderState>>>,
    known: Mutex<HashMap<Address, Known>>,
    offers_cache: Mutex<Option<(Option<Vec<Offer>>, i64)>>,
    offers_flight: tokio::sync::Mutex<()>,
    list_lament: Lament,
    list_error: Mutex<Option<String>>,
}

pub struct Providers {
    inner: Arc<Inner>,
}

fn now(inner: &Inner) -> i64 {
    (inner.hooks.now)()
}

fn state_of(inner: &Arc<Inner>, app_id: &str) -> Arc<ProviderState> {
    let mut states = inner.states.lock().unwrap();
    if let Some(state) = states.get(app_id) {
        return state.clone();
    }
    let weak = Arc::downgrade(inner);
    let state = Arc::new(ProviderState {
        app_id: app_id.to_string(),
        url: Mutex::new(None),
        identity: Mutex::new(None),
        identity_flight: crate::identity::SingleFlight::default(),
        connection: Mutex::new(None),
        connection_flight: crate::identity::SingleFlight::default(),
        checks: Mutex::new(CheckState::new()),
        check_lament: Lament::new(60),
        checks_flight: crate::identity::SingleFlight::default(),
        lookup_failed_at: Mutex::new(0),
        last_used: Mutex::new(0),
        relay: AttestorTlsRelay::new(
            Arc::new(ProviderSource {
                providers: weak,
                app_id: app_id.to_string(),
            }),
            inner.chain_id,
            inner.registry_address,
        ),
    });
    states.insert(app_id.to_string(), state.clone());
    state
}

fn set_url(state: &Arc<ProviderState>, url: &str) {
    let mut current = state.url.lock().unwrap();
    if current.as_deref() != Some(url) {
        *current = Some(url.to_string());
    }
}

struct ProviderSource {
    providers: Weak<Inner>,
    app_id: String,
}

#[async_trait]
impl StatementSource for ProviderSource {
    async fn provider(&self) -> anyhow::Result<Address> {
        let inner = self
            .providers
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("the provider directory is gone"))?;
        let state = state_of(&inner, &self.app_id);
        Ok(identity_of(&inner, &state).await?.signer)
    }

    async fn fetch(&self, provider: Address) -> anyhow::Result<Vec<u8>> {
        let inner = self
            .providers
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("the provider directory is gone"))?;
        let state = state_of(&inner, &self.app_id);
        match fetch_statement(&inner, &state, provider).await {
            Ok(body) => Ok(body),
            Err(first) => {
                let tried = state.url.lock().unwrap().clone().unwrap_or_default();
                let offer_list = Providers::list_after_or_read(&inner).await;
                let other = offer_list.and_then(|offers| {
                    offers
                        .iter()
                        .find(|entry| entry.app_id == state.app_id && entry.url != tried)
                        .map(|entry| entry.url.clone())
                });
                match other {
                    Some(url) => {
                        {
                            let mut known_urls = inner.known.lock().unwrap();
                            for known in known_urls.values_mut() {
                                if known.app_id == state.app_id {
                                    known.url = url.clone();
                                }
                            }
                        }
                        set_url(&state, &url);
                        fetch_statement(&inner, &state, provider)
                            .await
                            .map_err(|second| second.context(first))
                    }
                    None => Err(first),
                }
            }
        }
    }

    async fn own_tls_spki(&self) -> anyhow::Result<B256> {
        let inner = self
            .providers
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("the provider directory is gone"))?;
        inner.hooks.own_spki.spki().await
    }

    async fn reread_own_tls_spki(&self) -> anyhow::Result<B256> {
        let inner = self
            .providers
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("the provider directory is gone"))?;
        inner.hooks.own_spki.reread_spki().await
    }
}

fn plain_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .pool_idle_timeout(Duration::from_secs(10))
        .build()?)
}

async fn mock_identity(
    inner: &Arc<Inner>,
    state: &Arc<ProviderState>,
) -> anyhow::Result<CachedIdentity> {
    let url = state
        .url
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("provider {} has no URL", state.app_id))?;
    let client = plain_client()?;
    let response = match client
        .get(format!("{}/api/info", url.trim_end_matches('/')))
        .timeout(inner.settings.info_timeout)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            note_provider_no_answer(inner, state, None, true);
            anyhow::bail!("provider {} did not answer its /api/info", state.app_id);
        }
    };
    anyhow::ensure!(
        response.status().is_success(),
        "provider /api/info answered {}",
        response.status()
    );
    let body: serde_json::Value = response.json().await?;
    let signer = body["provider_address"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("provider /api/info names no provider_address"))?;
    anyhow::ensure!(
        body["app_id"].as_str() == Some(state.app_id.as_str()),
        "provider /api/info names another app"
    );
    Ok(CachedIdentity {
        signer,
        registered_at: body["registered_at"].as_u64().unwrap_or(0),
        expires_at: now(inner) + 240,
        pins: Vec::new(),
    })
}

fn identity_fresh(inner: &Arc<Inner>, state: &Arc<ProviderState>) -> Option<CachedIdentity> {
    let now = now(inner);
    state
        .identity
        .lock()
        .unwrap()
        .as_ref()
        .filter(|identity| identity.expires_at > now + inner.settings.identity_margin_secs)
        .cloned()
}

fn lookup_held(inner: &Arc<Inner>, state: &Arc<ProviderState>) -> bool {
    let failed_at = *state.lookup_failed_at.lock().unwrap();
    failed_at > 0 && now(inner) - failed_at < inner.settings.down_retry_secs
}

fn note_provider_no_answer(
    inner: &Arc<Inner>,
    state: &Arc<ProviderState>,
    used: Option<ConnectionKey>,
    throttle: bool,
) {
    let mut connection = state.connection.lock().unwrap();
    let hold_connection = match (&used, connection.as_ref()) {
        (Some(used), Some(cached)) => cached.key != *used,
        (None, _) => false,
        (Some(_), None) => false,
    };
    if !hold_connection {
        *connection = None;
    }
    drop(connection);
    let mut identity = state.identity.lock().unwrap();
    let hold_identity = match (&used, identity.as_ref()) {
        (Some(used), Some(current)) => current.signer != used.signer || current.pins != used.pins,
        (None, _) => false,
        (Some(_), None) => false,
    };
    if !hold_identity {
        *identity = None;
    }
    drop(identity);
    if throttle {
        *state.lookup_failed_at.lock().unwrap() = now(inner);
    }
}

fn identity_refresh_behind(inner: &Arc<Inner>, state: &Arc<ProviderState>) {
    let Some(current) = state.identity.lock().unwrap().clone() else {
        return;
    };
    if current.expires_at - now(inner) > inner.settings.background_margin_secs {
        return;
    }
    let for_work = state.clone();
    let for_call = state.clone();
    let inner_for_call = inner.clone();
    let inner_for_work = inner.clone();
    let wait = inner.settings.info_timeout;
    let cap = inner.settings.lookup_cap;
    tokio::spawn(async move {
        let _ = for_call
            .identity_flight
            .run_once(wait, cap, move || {
                Box::pin(identity_lookup(inner_for_work, for_work))
            })
            .await;
        let _ = inner_for_call;
    });
}

async fn identity_of(
    inner: &Arc<Inner>,
    state: &Arc<ProviderState>,
) -> anyhow::Result<CachedIdentity> {
    if let Some(cached) = identity_fresh(inner, state) {
        identity_refresh_behind(inner, state);
        return Ok(cached);
    }
    if lookup_held(inner, state) {
        anyhow::bail!(
            "provider {} did not answer its last lookups; none is started",
            state.app_id
        );
    }
    let for_work = state.clone();
    let inner_work = inner.clone();
    let wait = inner.settings.info_timeout;
    let cap = inner.settings.lookup_cap;
    match state
        .identity_flight
        .run_once(wait, cap, move || {
            Box::pin(identity_lookup(inner_work, for_work))
        })
        .await
    {
        Some(Ok(identity)) => Ok(identity),
        Some(Err(cause)) => anyhow::bail!("{cause:#}"),
        None => anyhow::bail!("provider {} did not say who it is in time", state.app_id),
    }
}

async fn identity_lookup(
    inner: Arc<Inner>,
    state: Arc<ProviderState>,
) -> anyhow::Result<CachedIdentity> {
    let fresh = match (&inner.hooks.resolve_app, &inner.hooks.app_info) {
        (Some(resolve_app), Some(app_info)) => {
            let resolved = resolve_app(state.app_id.clone()).await?;
            let (registered_at, owner) = app_info(state.app_id.clone()).await?;
            anyhow::ensure!(
                registered_at == resolved.registered_at && owner != Address::ZERO,
                "provider {} is not registered as this app instance",
                state.app_id
            );
            let (again_registered, again_owner) = app_info(state.app_id.clone()).await?;
            anyhow::ensure!(
                again_registered == registered_at && again_owner == owner,
                "provider registration changed during discovery"
            );
            anyhow::ensure!(
                resolved.expires_at > now(&inner) + inner.settings.identity_margin_secs,
                "provider identity lease has run out"
            );
            CachedIdentity {
                signer: resolved.signer,
                registered_at,
                expires_at: resolved.expires_at,
                pins: resolved.pins,
            }
        }
        _ => mock_identity(&inner, &state).await?,
    };
    let at = now(&inner);
    {
        let mut known = inner.known.lock().unwrap();
        known.retain(|_address, entry| entry.app_id != state.app_id);
        let url = state.url.lock().unwrap().clone().unwrap_or_default();
        known.insert(
            fresh.signer,
            Known {
                app_id: state.app_id.clone(),
                url,
                at,
            },
        );
    }
    *state.identity.lock().unwrap() = Some(fresh.clone());
    Ok(fresh)
}

async fn connection_of(
    inner: &Arc<Inner>,
    state: &Arc<ProviderState>,
) -> anyhow::Result<CachedConnection> {
    let url = state
        .url
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("provider {} has no URL", state.app_id))?;
    let identity = identity_of(inner, state).await?;
    let in_hand = ConnectionKey {
        signer: identity.signer,
        pins: identity.pins.clone(),
        url: url.clone(),
    };
    if let Some(cached) = state
        .connection
        .lock()
        .unwrap()
        .as_ref()
        .filter(|cached| cached.key == in_hand)
    {
        return Ok(cached.clone());
    }
    if lookup_held(inner, state) {
        anyhow::bail!(
            "provider {} did not answer its last lookups; none is started",
            state.app_id
        );
    }
    let for_work = state.clone();
    let inner_work = inner.clone();
    let wait = inner.settings.info_timeout;
    let cap = inner.settings.lookup_cap;
    match state
        .connection_flight
        .run_once(wait, cap, move || {
            Box::pin(connection_build(inner_work, for_work, url))
        })
        .await
    {
        Some(Ok(connection)) => Ok(connection),
        Some(Err(cause)) => anyhow::bail!("{cause:#}"),
        None => anyhow::bail!(
            "provider {} did not answer its /api/info in time",
            state.app_id
        ),
    }
}

async fn connection_build(
    inner: Arc<Inner>,
    state: Arc<ProviderState>,
    url: String,
) -> anyhow::Result<CachedConnection> {
    let identity = identity_of(&inner, &state).await?;
    let client = if inner.hooks.resolve_app.is_some() {
        broker_client(identity.pins.clone())?
    } else {
        plain_client()?
    };
    let response = match client
        .get(format!("{}/api/info", url.trim_end_matches('/')))
        .timeout(inner.settings.info_timeout)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            note_provider_no_answer(
                &inner,
                &state,
                Some(ConnectionKey {
                    signer: identity.signer,
                    pins: identity.pins.clone(),
                    url,
                }),
                true,
            );
            anyhow::bail!("provider {} did not answer its /api/info", state.app_id);
        }
    };
    anyhow::ensure!(
        response.status().is_success(),
        "provider /api/info answered {}",
        response.status()
    );
    let info: serde_json::Value = response.json().await?;
    anyhow::ensure!(
        info["provider_address"]
            .as_str()
            .and_then(|s| s.parse::<Address>().ok())
            == Some(identity.signer),
        "provider /api/info names another app signer"
    );
    anyhow::ensure!(
        info["app_id"].as_str() == Some(state.app_id.as_str()),
        "provider /api/info names another app"
    );
    let fresh = CachedConnection {
        key: ConnectionKey {
            signer: identity.signer,
            pins: identity.pins.clone(),
            url,
        },
        client,
    };
    *state.connection.lock().unwrap() = Some(fresh.clone());
    Ok(fresh)
}

impl Providers {
    async fn offer_list(inner: &Arc<Inner>) -> Result<Vec<Offer>, OffersMissing> {
        let current = now(inner);
        let fresh = |cached: &Option<Vec<Offer>>, at: i64| {
            let ttl = match cached {
                Some(_) => inner.settings.offers_ttl_secs,
                None => inner.settings.unknown_addr_ttl_secs,
            };
            current - at < ttl
        };
        if let Some((cached, at)) = inner.offers_cache.lock().unwrap().as_ref() {
            if fresh(cached, *at) {
                return match cached.clone() {
                    Some(offers) => Ok(offers),
                    None => Err(OffersMissing::Unavailable),
                };
            }
        }
        let _flight = inner.offers_flight.lock().await;
        if let Some((cached, at)) = inner.offers_cache.lock().unwrap().as_ref() {
            if fresh(cached, *at) {
                return match cached.clone() {
                    Some(offers) => Ok(offers),
                    None => Err(OffersMissing::Unavailable),
                };
            }
        }
        Self::read_list(inner).await
    }

    async fn read_list(inner: &Arc<Inner>) -> Result<Vec<Offer>, OffersMissing> {
        match inner.broker.offers().await {
            Ok(offers) => {
                *inner.offers_cache.lock().unwrap() = Some((Some(offers.clone()), now(inner)));
                *inner.list_error.lock().unwrap() = None;
                inner.list_lament.recovered("the list");
                drop_unused(inner, &offers);
                adopt_urls(inner, &offers);
                Ok(offers)
            }
            Err(cause) => {
                let cause = format!("{cause:#}");
                *inner.offers_cache.lock().unwrap() = Some((None, now(inner)));
                *inner.list_error.lock().unwrap() = Some(cause.clone());
                inner.list_lament.failing("the list", &cause, now(inner));
                Err(OffersMissing::Unavailable)
            }
        }
    }

    async fn list_after_or_read(inner: &Arc<Inner>) -> Option<Vec<Offer>> {
        let _flight = inner.offers_flight.lock().await;
        let (in_hand, at) = inner
            .offers_cache
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .map_or((None, 0), |(offers, at)| (offers, at));
        let current = now(inner);
        if let Some(offers) = in_hand.as_ref() {
            if current - at < inner.settings.unknown_addr_ttl_secs {
                return Some(offers.clone());
            }
        }
        Providers::read_list(inner).await.ok().or(in_hand)
    }

    async fn find_app(
        inner: &Arc<Inner>,
        address: Address,
    ) -> Result<(String, String), RelayError> {
        let current = now(inner);
        let known = inner.known.lock().unwrap().get(&address).cloned();
        if let Some(known) = known {
            return Ok((known.app_id, known.url));
        }
        let _ = current;
        let offers = match Self::offer_list(inner).await {
            Ok(offers) => offers,
            Err(OffersMissing::Unavailable) => return Err(RelayError::Unavailable),
        };
        for entry in offers.iter().filter(|entry| entry.signer == Some(address)) {
            let state = state_of(inner, &entry.app_id);
            set_url(&state, &entry.url);
            let confirmed = match identity_of(inner, &state).await {
                Ok(identity) => identity.signer == address,
                Err(_) => false,
            };
            if confirmed {
                if let Some(known) = inner.known.lock().unwrap().get(&address) {
                    return Ok((known.app_id.clone(), known.url.clone()));
                }
                return Ok((entry.app_id.clone(), entry.url.clone()));
            }
        }
        Err(RelayError::UnknownProvider)
    }

    async fn check_state(inner: &Arc<Inner>, state: &Arc<ProviderState>) -> bool {
        let limit = inner.settings.check_timeout;
        let cap = inner.settings.check_timeout;
        let inner_work = inner.clone();
        let state_work = state.clone();
        let result = state
            .checks_flight
            .run_once(limit, cap, move || {
                Box::pin(async move {
                    let source = ProviderSource {
                        providers: Arc::downgrade(&inner_work),
                        app_id: state_work.app_id.clone(),
                    };
                    let checked = tokio::time::timeout(
                        inner_work.settings.check_timeout,
                        check_source(&source, inner_work.chain_id, inner_work.registry_address),
                    )
                    .await;
                    let at = now(&inner_work);
                    let ok = matches!(checked, Ok(Ok(())));
                    let cause = match &checked {
                        Ok(Ok(())) => None,
                        Ok(Err(cause)) => Some(format!("{cause:#}")),
                        Err(_) => Some("no answer within the check timeout".to_string()),
                    };
                    {
                        let mut checks = state_work.checks.lock().unwrap();
                        if ok {
                            checks.last_ok = Some(at);
                            checks.last_fail = None;
                            checks.last_fail_cause = None;
                        } else {
                            checks.last_fail = Some(at);
                            checks.last_fail_cause.clone_from(&cause);
                        }
                    }
                    *state_work.last_used.lock().unwrap() = at;
                    match &cause {
                        Some(cause) => {
                            state_work
                                .check_lament
                                .failing(&state_work.app_id, cause, at)
                        }
                        None => state_work.check_lament.recovered(&state_work.app_id),
                    }
                    if ok {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!(
                            "provider {} serves no attestor TLS statement now",
                            state_work.app_id
                        ))
                    }
                })
            })
            .await;
        matches!(result, Some(Ok(())))
    }
}

fn adopt_urls(inner: &Arc<Inner>, offers: &[Offer]) {
    for entry in offers.iter() {
        if let Some(state) = inner.states.lock().unwrap().get(&entry.app_id) {
            set_url(state, &entry.url);
        }
        inner
            .known
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|(_address, known)| {
                if known.app_id == entry.app_id {
                    known.url = entry.url.clone();
                }
            });
    }
}

fn drop_unused(inner: &Arc<Inner>, offers: &[Offer]) {
    let now = now(inner);
    let listed: HashSet<String> = offers.iter().map(|entry| entry.app_id.clone()).collect();
    let drop_after = inner.settings.provider_drop_secs;
    inner.states.lock().unwrap().retain(|_app, state| {
        listed.contains(&state.app_id) || now - *state.last_used.lock().unwrap() < drop_after
    });
    inner
        .known
        .lock()
        .unwrap()
        .retain(|_address, known| listed.contains(&known.app_id) || now - known.at < drop_after);
}

async fn fetch_statement(
    inner: &Arc<Inner>,
    state: &Arc<ProviderState>,
    provider: Address,
) -> anyhow::Result<Vec<u8>> {
    let connection = connection_of(inner, state).await?;
    anyhow::ensure!(
        connection.key.signer == provider,
        "the provider changed its signer while its statement was fetched"
    );
    let response = match connection
        .client
        .get(format!(
            "{}/api/attestor-tls",
            connection.key.url.trim_end_matches('/')
        ))
        .timeout(inner.settings.fetch_timeout)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            note_provider_no_answer(inner, state, Some(connection.key.clone()), false);
            anyhow::bail!("provider {} did not answer its statement", state.app_id);
        }
    };
    anyhow::ensure!(
        response.status() == reqwest::StatusCode::OK,
        "provider /api/attestor-tls answered {}",
        response.status()
    );
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        anyhow::ensure!(
            body.len() <= crate::attestor_tls::MAX_BODY_BYTES,
            "provider attestor-tls response too large"
        );
    }
    Ok(body)
}

impl Providers {
    pub fn new(
        broker: Arc<dyn BrokerApi>,
        chain_id: u64,
        registry_address: Address,
        hooks: ProvidersHooks,
        settings: ProvidersSettings,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                broker,
                chain_id,
                registry_address,
                hooks,
                settings,
                states: Mutex::new(HashMap::new()),
                known: Mutex::new(HashMap::new()),
                offers_cache: Mutex::new(None),
                offers_flight: tokio::sync::Mutex::new(()),
                list_lament: Lament::new(60),
                list_error: Mutex::new(None),
            }),
        }
    }

    pub fn into_shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    #[cfg(test)]
    pub(crate) fn lament_counts(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering as Test;
        let mut warnings = self.inner.list_lament.warns.load(Test::SeqCst);
        let mut successes = self.inner.list_lament.infos.load(Test::SeqCst);
        for state in self.inner.states.lock().unwrap().values() {
            warnings += state.check_lament.warns.load(Test::SeqCst);
            successes += state.check_lament.infos.load(Test::SeqCst);
        }
        (warnings, successes)
    }

    #[cfg(test)]
    pub(crate) fn directory_sizes(&self) -> Vec<usize> {
        vec![
            self.inner.states.lock().unwrap().len(),
            self.inner.known.lock().unwrap().len(),
        ]
    }

    async fn url_of_app(inner: &Arc<Inner>, app_id: &str) -> anyhow::Result<String> {
        if let Some(url) = inner
            .states
            .lock()
            .unwrap()
            .get(app_id)
            .and_then(|state| state.url.lock().unwrap().clone())
        {
            return Ok(url);
        }
        let offers = match Self::offer_list(inner).await {
            Ok(offers) => offers,
            Err(OffersMissing::Unavailable) => anyhow::bail!("the broker's list cannot be had"),
        };
        offers
            .iter()
            .find(|entry| entry.app_id == app_id)
            .map(|entry| entry.url.clone())
            .ok_or_else(|| anyhow::anyhow!("provider {app_id} has no URL"))
    }
}

#[async_trait]
impl ProviderDirectory for Providers {
    async fn issuer(&self, app_id: &str) -> anyhow::Result<SandboxServiceIdentity> {
        let inner = self.inner.clone();
        let state = state_of(&inner, app_id);
        let identity = identity_of(&inner, &state).await?;
        Ok(SandboxServiceIdentity {
            provider: identity.signer,
            chain_id: inner.chain_id,
            registry_address: inner.registry_address,
            app_id: app_id.to_string(),
            registered_at: identity.registered_at,
            expires_at: identity.expires_at,
        })
    }

    async fn attestor_tls_statement(&self, provider: Address) -> Result<Bytes, RelayError> {
        let inner = self.inner.clone();
        let (app_id, url) = Self::find_app(&inner, provider).await?;
        let state = state_of(&inner, &app_id);
        set_url(&state, &url);
        let at = now(&inner);
        *state.last_used.lock().unwrap() = at;
        if let Some(known) = inner.known.lock().unwrap().get_mut(&provider) {
            known.at = at;
        }
        state.relay.statement(provider).await
    }

    async fn check_reports(&self, app_id: &str) -> anyhow::Result<()> {
        let inner = self.inner.clone();
        let url = Self::url_of_app(&inner, app_id).await?;
        let state = state_of(&inner, app_id);
        set_url(&state, &url);
        let ok = Self::check_state(&inner, &state).await;
        let cause = state
            .checks
            .lock()
            .unwrap()
            .last_fail_cause
            .clone()
            .unwrap_or_default();
        anyhow::ensure!(
            ok,
            "provider {app_id} serves no attestor TLS statement now: {cause}"
        );
        Ok(())
    }

    async fn ready(&self) -> anyhow::Result<Vec<String>> {
        let inner = self.inner.clone();
        let offers = match Self::offer_list(&inner).await {
            Ok(offers) => offers,
            Err(OffersMissing::Unavailable) => {
                let cause = inner.list_error.lock().unwrap().clone().unwrap_or_default();
                anyhow::bail!("the broker's list cannot be had: {cause}")
            }
        };
        let current = now(&inner);
        let mut ready: Vec<String> = Vec::new();
        let mut stale: Vec<Arc<ProviderState>> = Vec::new();
        for entry in offers.iter().filter(|entry| entry.listed) {
            let state = state_of(&inner, &entry.app_id);
            set_url(&state, &entry.url);
            let checks = state.checks.lock().unwrap();
            match checks.last_ok {
                Some(checked) if current - checked < inner.settings.ready_stale_secs => {
                    ready.push(entry.app_id.clone());
                }
                _ => {
                    if checks
                        .last_fail
                        .is_some_and(|failed| current - failed < inner.settings.ready_retry_secs)
                    {
                        continue;
                    }
                    stale.push(state.clone());
                }
            }
        }
        if !stale.is_empty() {
            let checks: Vec<_> = stale
                .iter()
                .map(|state| Self::check_state(&inner, state))
                .collect();
            let _ended = tokio::time::timeout(
                inner.settings.ready_budget,
                futures::future::join_all(checks),
            )
            .await;
            for state in stale.iter() {
                let checks = state.checks.lock().unwrap();
                if checks
                    .last_ok
                    .is_some_and(|checked| current - checked < inner.settings.ready_stale_secs)
                {
                    ready.push(state.app_id.clone());
                }
            }
        }
        ready.sort();
        ready.dedup();
        Ok(ready)
    }
}

#[cfg(test)]
pub(crate) struct HookLog {
    pub(crate) resolves: std::sync::atomic::AtomicUsize,
    pub(crate) info_reads: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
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
    pub(crate) hang: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl ListBroker {
    pub(crate) fn new(offers: Vec<crate::broker::Offer>) -> Self {
        Self {
            offers: std::sync::Mutex::new(offers),
            lists: std::sync::atomic::AtomicUsize::new(0),
            down: std::sync::atomic::AtomicBool::new(false),
            hang: std::sync::atomic::AtomicBool::new(false),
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
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        anyhow::ensure!(!self.down.load(Ordering::SeqCst), "no list");
        self.lists.fetch_add(1, Ordering::SeqCst);
        Ok(self.offers.lock().unwrap().clone())
    }
}

#[cfg(test)]
mod providers_tests {
    use crate::broker::{Offer, ProviderDirectory};
    use crate::broker_http::standin::{Reaction, Standin};
    use crate::broker_http::{
        HookLog, ListBroker, OwnTlsSpki, Providers, ProvidersHooks, ProvidersSettings, ResolvedApp,
    };
    use crate::identity::NowFn;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const CHAIN_ID: u64 = 16602;
    const REGISTRY: Address = Address::repeat_byte(0x79);

    fn prov_signer() -> Address {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55))
            .unwrap()
            .address()
    }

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
        replace_provider_info(app_id, &format!("{signer:#x}"))
    }

    fn replace_provider_info(app_id: &str, signer: &str) -> Vec<u8> {
        let body = crate::broker_http::wire::recorded_call("provider info")["body"]
            .as_str()
            .unwrap()
            .to_string();
        let body = body.replace("prov-app", app_id);
        body.replace("0x0f66762F30c87aF47f0A08c8CC8Cb2D6AA452A66", signer)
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

    async fn fixture(offers: Vec<Offer>) -> Fixture {
        let broker = Arc::new(ListBroker::new(offers));
        let log = Arc::new(HookLog::default());
        let (clock, now) = movable_clock();
        let hooks = ProvidersHooks {
            resolve_app: None,
            app_info: None,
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

    fn verify_statement(statement: &alloy::primitives::Bytes, key: &PrivateKeySigner) {
        let parsed = crate::attestor_tls::Statement::parse(statement).unwrap();
        parsed
            .verify(
                key.address(),
                CHAIN_ID,
                REGISTRY,
                chrono::Utc::now().timestamp() as u64,
            )
            .unwrap();
        assert!(parsed.pins(&B256::repeat_byte(1)));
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
        let f = fixture(offers).await;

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
        verify_statement(&statement, &key_a);
        assert_eq!(
            hanging.await.unwrap(),
            Err(crate::attestor_tls::RelayError::Unavailable)
        );
        let statement = f
            .providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        verify_statement(&statement, &key_a);
        assert_eq!(
            fetches(&server_a),
            1,
            "the second answer comes from the cache"
        );
        server_a.stop();
        server_b.stop();
    }

    #[tokio::test]
    async fn an_address_nobody_lists_costs_one_list_request_and_no_resolve() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let offers = vec![offer("app-a", key_a.address(), server_a.url.clone(), true)];
        let f = fixture(offers).await;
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
        let f = fixture(offers).await;
        assert_eq!(
            f.providers.attestor_tls_statement(liar).await,
            Err(crate::attestor_tls::RelayError::UnknownProvider)
        );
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
        let f = fixture(offers).await;
        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        assert_eq!(fetches(&server_1), 1);

        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .ok();
        server_1.stop();
        let server_2 = provider_server("app-a", key_a.clone(), Serve::Statement(61)).await;
        f.broker.set_offers(vec![offer(
            "app-a",
            key_a.address(),
            server_2.url.clone(),
            true,
        )]);
        f.clock.fetch_add(61, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        assert_eq!(
            fetches(&server_2),
            1,
            "the new URL is taken within the request"
        );
        assert_eq!(fetches(&server_1), 1);
        server_2.stop();
    }

    #[tokio::test]
    async fn a_broker_that_is_down_keeps_a_warm_cache_and_costs_a_cold_one() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let offers = vec![offer("app-a", key_a.address(), server_a.url.clone(), true)];
        let f = fixture(offers).await;
        f.providers
            .attestor_tls_statement(key_a.address())
            .await
            .unwrap();
        f.clock.fetch_add(61, Ordering::SeqCst);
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
        let f = fixture(offers).await;
        let started = Instant::now();
        assert_eq!(
            f.providers.ready().await.unwrap(),
            vec!["app-d".to_string()]
        );
        assert!(started.elapsed() < Duration::from_secs(3), "{started:?}");
        assert_eq!(
            f.providers.ready().await.unwrap(),
            vec!["app-d".to_string()]
        );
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
        let f = fixture(Vec::new()).await;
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
        let (_clock, now) = movable_clock();
        let log_resolve = log.clone();
        let signer = key_a.address();
        let resolve = Arc::new(move |_app_id: String| {
            let log_resolve = log_resolve.clone();
            Box::pin(async move {
                log_resolve.resolves.fetch_add(1, Ordering::SeqCst);
                Ok(ResolvedApp {
                    signer,
                    registered_at: 1_700_000_000,
                    expires_at: chrono::Utc::now().timestamp() + 400,
                    pins: Vec::new(),
                })
            }) as futures::future::BoxFuture<'static, anyhow::Result<ResolvedApp>>
        });
        let log_info = log.clone();
        let app_info = Arc::new(move |_app_id: String| {
            let log_info = log_info.clone();
            Box::pin(async move {
                let reads = log_info.info_reads.fetch_add(1, Ordering::SeqCst) + 1;
                Ok((
                    if reads <= 1 {
                        1_700_000_000u64
                    } else {
                        1_700_000_001
                    },
                    Address::repeat_byte(0x42),
                ))
            }) as futures::future::BoxFuture<'static, anyhow::Result<(u64, Address)>>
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
        assert!(error.to_string().contains("registration"), "{error:#}");
        assert_eq!(log.info_reads.load(Ordering::SeqCst), 2);
        assert_eq!(log.resolves.load(Ordering::SeqCst), 1);
        server_a.stop();
    }

    #[tokio::test]
    async fn an_issuer_is_read_once_and_cached_until_its_lease_ends() {
        let key_a = provider_key(0x55);
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let offers = vec![offer("app-a", key_a.address(), server_a.url.clone(), true)];
        let broker = Arc::new(ListBroker::new(offers));
        let log = Arc::new(HookLog::default());
        let (clock, now) = movable_clock();
        let signer = key_a.address();
        let log_resolve = log.clone();
        let clock_resolve = clock.clone();
        let resolve = Arc::new(move |_app_id: String| {
            let log_resolve = log_resolve.clone();
            let clock_resolve = clock_resolve.clone();
            Box::pin(async move {
                log_resolve.resolves.fetch_add(1, Ordering::SeqCst);
                Ok(ResolvedApp {
                    signer,
                    registered_at: 1_700_000_000,
                    expires_at: clock_resolve.load(Ordering::SeqCst) + 400,
                    pins: Vec::new(),
                })
            }) as futures::future::BoxFuture<'static, anyhow::Result<ResolvedApp>>
        });
        let log_info = log.clone();
        let app_info = Arc::new(move |_app_id: String| {
            let log_info = log_info.clone();
            Box::pin(async move {
                log_info.info_reads.fetch_add(1, Ordering::SeqCst);
                Ok((1_700_000_000u64, Address::repeat_byte(0x42)))
            }) as futures::future::BoxFuture<'static, anyhow::Result<(u64, Address)>>
        });
        let hooks = ProvidersHooks {
            resolve_app: Some(resolve),
            app_info: Some(app_info),
            own_spki: Arc::new(StaticSpki(B256::repeat_byte(1))),
            now,
        };
        let providers = Arc::new(Providers::new(
            broker,
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings::default(),
        ));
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
        assert_eq!(log.resolves.load(Ordering::SeqCst), 1);
        assert_eq!(log.info_reads.load(Ordering::SeqCst), 2);
        clock.fetch_add(397, Ordering::SeqCst);
        providers.issuer("app-a").await.unwrap();
        assert_eq!(log.resolves.load(Ordering::SeqCst), 2);
        server_a.stop();
    }
}

#[cfg(test)]
mod restart_tests {
    use crate::broker::{Offer, ProviderDirectory};
    use crate::broker_http::standin::{Handler, Reaction, Standin};
    use crate::broker_http::tls::{PIN_A, PIN_B};
    use crate::broker_http::{ListBroker, Providers, ProvidersHooks, ResolvedApp};
    use crate::identity::NowFn;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use futures::future::BoxFuture;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const CHAIN_ID: u64 = 16602;
    const REGISTRY: Address = Address::repeat_byte(0x79);
    const PROV: &str = "prov-app";
    const CERT_A: &str = include_str!("../../testdata/tls-a.cert.pem");
    const KEY_A: &str = include_str!("../../testdata/tls-a.key.pem");
    const CERT_B: &str = include_str!("../../testdata/tls-b.cert.pem");
    const KEY_B: &str = include_str!("../../testdata/tls-b.key.pem");

    fn prov_signer() -> Address {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55))
            .unwrap()
            .address()
    }

    fn movable_clock() -> (Arc<AtomicI64>, NowFn) {
        let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let time = time.clone();
            Arc::new(move || time.load(Ordering::SeqCst))
        };
        (time, now)
    }

    fn info_body(app_id: &str, signer: Address) -> Vec<u8> {
        let record = crate::broker_http::wire::recorded_call("provider info");
        record["body"]
            .as_str()
            .unwrap()
            .replace("prov-app", app_id)
            .replace(
                "0x0f66762F30c87aF47f0A08c8CC8Cb2D6AA452A66",
                &format!("{signer:#x}"),
            )
            .into_bytes()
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

    struct RestartSpki(B256);

    #[async_trait::async_trait]
    impl crate::broker_http::OwnTlsSpki for RestartSpki {
        async fn spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
        async fn reread_spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
    }

    struct RestartFixture {
        providers: Arc<Providers>,
        resolves: Arc<AtomicUsize>,
        pins: Arc<Mutex<&'static str>>,
        clock: Arc<AtomicI64>,
    }

    async fn restart_fixture(url: String, lease: i64) -> RestartFixture {
        let (clock, now) = movable_clock();
        let resolves = Arc::new(AtomicUsize::new(0));
        let pins = Arc::new(Mutex::new(PIN_A));
        let clock_hook = clock.clone();
        let resolve_logged = resolves.clone();
        let pins_resolved = pins.clone();
        let resolve = Arc::new(move |_app_id: String| {
            let clock = clock_hook.clone();
            let resolves = resolve_logged.clone();
            let pin = pins_resolved.clone();
            Box::pin(async move {
                resolves.fetch_add(1, Ordering::SeqCst);
                Ok(ResolvedApp {
                    signer: prov_signer(),
                    registered_at: 1_700_000_000,
                    expires_at: clock.load(Ordering::SeqCst) + lease,
                    pins: vec![(*pin.lock().unwrap()).to_string()],
                })
            }) as BoxFuture<'static, anyhow::Result<ResolvedApp>>
        });
        let app_info = Arc::new(|_app_id: String| {
            Box::pin(async move { Ok((1_700_000_000u64, Address::repeat_byte(0x42))) })
                as BoxFuture<'static, anyhow::Result<(u64, Address)>>
        });
        let hooks = ProvidersHooks {
            resolve_app: Some(resolve),
            app_info: Some(app_info),
            own_spki: Arc::new(RestartSpki(B256::repeat_byte(1))),
            now,
        };
        let broker = Arc::new(ListBroker::new(vec![Offer {
            app_id: PROV.into(),
            url,
            listed: true,
            signer: Some(prov_signer()),
        }]));
        let providers = Arc::new(Providers::new(
            broker,
            CHAIN_ID,
            REGISTRY,
            hooks,
            crate::broker_http::ProvidersSettings {
                check_timeout: Duration::from_millis(800),
                info_timeout: Duration::from_millis(800),
                fetch_timeout: Duration::from_millis(800),
                lookup_cap: Duration::from_secs(5),
                ..crate::broker_http::ProvidersSettings::default()
            },
        ));
        RestartFixture {
            providers,
            resolves,
            pins,
            clock,
        }
    }

    fn provider_handler(cert_key: B256) -> Handler {
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
        let statement = statement_body(&key, 300);
        let app = PROV.to_string();
        let _ = cert_key;
        Arc::new(move |recorded| {
            if recorded.path.ends_with("/api/info") {
                return Reaction::Answer {
                    status: 200,
                    body: info_body(&app, key.address()),
                };
            }
            Reaction::Answer {
                status: 200,
                body: statement.clone(),
            }
        })
    }

    #[tokio::test]
    async fn a_provider_that_restarts_with_a_new_key_is_found_again_at_most_one_check_later() {
        let server_a = Standin::start_tls(provider_handler(B256::ZERO), CERT_A, KEY_A).await;
        let f = restart_fixture(server_a.url.clone(), 400).await;
        f.providers.check_reports(PROV).await.unwrap();

        let addr = server_a.addr;
        server_a.stop();
        let server_b = Standin::start_tls_at(
            provider_handler(B256::ZERO),
            &addr.to_string(),
            CERT_B,
            KEY_B,
        )
        .await;
        *f.pins.lock().unwrap() = PIN_B;

        assert!(f.providers.check_reports(PROV).await.is_err());
        tokio::time::sleep(Duration::from_millis(150)).await;
        f.providers.check_reports(PROV).await.unwrap();
        assert!(
            f.resolves.load(Ordering::SeqCst) <= 3,
            "the first identity's lease still runs; the new key is taken after one failure"
        );

        server_b.stop();
    }

    #[tokio::test]
    async fn a_resolver_that_still_names_the_old_key_gets_an_error_and_no_request() {
        let server_a = Standin::start_tls(provider_handler(B256::ZERO), CERT_A, KEY_A).await;
        let f = restart_fixture(server_a.url.clone(), 60).await;
        f.providers.check_reports(PROV).await.unwrap();
        let addr = server_a.addr;
        server_a.stop();
        let server_b = Standin::start_tls_at(
            provider_handler(B256::ZERO),
            &addr.to_string(),
            CERT_B,
            KEY_B,
        )
        .await;
        let got_error = |value: bool| (!value).then_some(());
        assert!(got_error(f.providers.check_reports(PROV).await.is_err()).is_none());
        tokio::time::sleep(Duration::from_millis(150)).await;
        f.clock.fetch_add(11, Ordering::SeqCst);
        assert!(f.providers.check_reports(PROV).await.is_err());
        assert_eq!(
            server_b.count(),
            0,
            "the resolver names key a, so nothing reaches the machine with key b"
        );
        server_b.stop();
    }

    #[tokio::test]
    async fn a_provider_that_is_down_costs_one_lookup_every_ten_seconds() {
        let f = restart_fixture("https://127.0.0.1:1".into(), 60).await;
        let started = Instant::now();
        for _ in 0..50 {
            assert!(f.providers.check_reports(PROV).await.is_err());
        }
        assert!(started.elapsed() < Duration::from_secs(10), "{started:?}");
        assert_eq!(
            f.resolves.load(Ordering::SeqCst),
            1,
            "fifty calls within a second cost one lookup"
        );
    }
}

#[cfg(test)]
mod ready_tests {
    use crate::broker::{Offer, ProviderDirectory};
    use crate::broker_http::standin::{Handler, Reaction, Standin};
    use crate::broker_http::{HookLog, ListBroker, Providers, ProvidersHooks, ProvidersSettings};
    use crate::identity::NowFn;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;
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

    fn info_body(app_id: &str, signer: Address) -> Vec<u8> {
        crate::broker_http::wire::recorded_call("provider info")["body"]
            .as_str()
            .unwrap()
            .replace("prov-app", app_id)
            .replace(
                "0x0f66762F30c87aF47f0A08c8CC8Cb2D6AA452A66",
                &format!("{signer:#x}"),
            )
            .into_bytes()
    }

    enum Serve {
        Statement(u64),
        Hang,
    }

    async fn provider_server(app_id: &str, key: PrivateKeySigner, serve: Serve) -> Standin {
        let app = app_id.to_string();
        let statement = match serve {
            Serve::Statement(lease) => {
                let now = chrono::Utc::now().timestamp() as u64;
                crate::mocks::signed_attestor_tls(
                    &key,
                    CHAIN_ID,
                    REGISTRY,
                    &[B256::repeat_byte(1)],
                    now,
                    now + lease,
                )
            }
            Serve::Hang => Vec::new(),
        };
        let handler: Handler = Arc::new(move |recorded| {
            if recorded.path.ends_with("/api/info") {
                return Reaction::Answer {
                    status: 200,
                    body: info_body(&app, key.address()),
                };
            }
            if recorded.path.ends_with("/api/attestor-tls") {
                return match serve {
                    Serve::Statement(_) => Reaction::Answer {
                        status: 200,
                        body: statement.clone(),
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

    struct ReadySpki(B256);

    #[async_trait::async_trait]
    impl crate::broker_http::OwnTlsSpki for ReadySpki {
        async fn spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
        async fn reread_spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
    }

    struct ReadyFixture {
        providers: Arc<Providers>,
        clock: Arc<AtomicI64>,
        _log: Arc<HookLog>,
    }

    async fn ready_fixture(offers: Vec<Offer>) -> ReadyFixture {
        let broker = Arc::new(ListBroker::new(offers));
        let log = Arc::new(HookLog::default());
        let (clock, now) = movable_clock();
        let hooks = ProvidersHooks {
            resolve_app: None,
            app_info: None,
            own_spki: Arc::new(ReadySpki(B256::repeat_byte(1))),
            now,
        };
        let providers = Arc::new(Providers::new(
            broker,
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings {
                check_timeout: Duration::from_millis(600),
                ready_budget: Duration::from_millis(300),
                info_timeout: Duration::from_millis(300),
                fetch_timeout: Duration::from_millis(500),
                ..ProvidersSettings::default()
            },
        ));
        ReadyFixture {
            providers,
            clock,
            _log: log,
        }
    }

    fn key(byte: u8) -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(byte)).unwrap()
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
    async fn one_hanging_provider_does_not_cost_the_others_their_results() {
        let good_1 = provider_server("good-1", key(0x55), Serve::Statement(300)).await;
        let good_2 = provider_server("good-2", key(0x56), Serve::Statement(300)).await;
        let hangs = provider_server("hangs", key(0x57), Serve::Hang).await;
        let f = ready_fixture(vec![
            Offer {
                app_id: "good-1".into(),
                url: good_1.url.clone(),
                listed: true,
                signer: Some(key(0x55).address()),
            },
            Offer {
                app_id: "good-2".into(),
                url: good_2.url.clone(),
                listed: true,
                signer: Some(key(0x56).address()),
            },
            Offer {
                app_id: "hangs".into(),
                url: hangs.url.clone(),
                listed: true,
                signer: Some(key(0x57).address()),
            },
        ])
        .await;

        let started = Instant::now();
        assert_eq!(
            f.providers.ready().await.unwrap(),
            vec!["good-1".to_string(), "good-2".to_string()]
        );
        assert!(started.elapsed() < Duration::from_secs(2), "{started:?}");

        tokio::time::sleep(Duration::from_millis(700)).await;
        let started = Instant::now();
        assert_eq!(
            f.providers.ready().await.unwrap(),
            vec!["good-1".to_string(), "good-2".to_string()]
        );
        assert!(started.elapsed() < Duration::from_millis(50), "{started:?}");
        assert_eq!(fetches(&good_1), 1, "the second ready asks nobody");
        assert_eq!(fetches(&good_2), 1, "the second ready asks nobody");

        f.clock.fetch_add(301, Ordering::SeqCst);
        let first = {
            let providers = f.providers.clone();
            tokio::spawn(async move { providers.ready().await })
        };
        let second = {
            let providers = f.providers.clone();
            tokio::spawn(async move { providers.ready().await })
        };
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        assert_eq!(fetches(&good_1), 2, "each provider is asked once");
        assert_eq!(fetches(&good_2), 2, "each provider is asked once");
        assert_eq!(fetches(&hangs), 2, "the hanging one is asked once too");
        good_1.stop();
        good_2.stop();
        hangs.stop();
    }
}

#[cfg(test)]
mod kept_statement_tests {
    use crate::broker::{Offer, ProviderDirectory};
    use crate::broker_http::standin::{Handler, Reaction, Standin};
    use crate::broker_http::{ListBroker, Providers, ProvidersHooks, ProvidersSettings};
    use crate::identity::NowFn;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const CHAIN_ID: u64 = 16602;
    const REGISTRY: Address = Address::repeat_byte(0x79);
    const APP: &str = "prov-app";

    fn movable_clock() -> (Arc<AtomicI64>, NowFn) {
        let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let time = time.clone();
            Arc::new(move || time.load(Ordering::SeqCst))
        };
        (time, now)
    }

    fn info_body(signer: Address) -> Vec<u8> {
        crate::broker_http::wire::recorded_call("provider info")["body"]
            .as_str()
            .unwrap()
            .replace("prov-app", APP)
            .replace(
                "0x0f66762F30c87aF47f0A08c8CC8Cb2D6AA452A66",
                &format!("{signer:#x}"),
            )
            .into_bytes()
    }

    async fn provider_server(signer: Address, lease: u64) -> Standin {
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
        let _ = key;
        let signer_address = signer;
        let statement = {
            let signing_key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
            let now = chrono::Utc::now().timestamp() as u64;
            crate::mocks::signed_attestor_tls(
                &signing_key,
                CHAIN_ID,
                REGISTRY,
                &[B256::repeat_byte(1)],
                now,
                now + lease,
            )
        };
        let handler: Handler = Arc::new(move |recorded| {
            if recorded.path.ends_with("/api/info") {
                return Reaction::Answer {
                    status: 200,
                    body: info_body(signer_address),
                };
            }
            Reaction::Answer {
                status: 200,
                body: statement.clone(),
            }
        });
        Standin::start(handler).await
    }

    struct KeptSpki(B256);

    #[async_trait::async_trait]
    impl crate::broker_http::OwnTlsSpki for KeptSpki {
        async fn spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
        async fn reread_spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
    }

    struct KeptFixture {
        providers: Arc<Providers>,
        broker: Arc<ListBroker>,
        clock: Arc<AtomicI64>,
    }

    async fn kept_fixture(offers: Vec<Offer>) -> KeptFixture {
        let broker = Arc::new(ListBroker::new(offers));
        let (clock, now) = movable_clock();
        let hooks = ProvidersHooks {
            resolve_app: None,
            app_info: None,
            own_spki: Arc::new(KeptSpki(B256::repeat_byte(1))),
            now,
        };
        let providers = Arc::new(Providers::new(
            broker.clone(),
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings {
                check_timeout: Duration::from_millis(600),
                info_timeout: Duration::from_millis(300),
                fetch_timeout: Duration::from_millis(300),
                ..ProvidersSettings::default()
            },
        ));
        KeptFixture {
            providers,
            broker,
            clock,
        }
    }

    fn signer() -> Address {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55))
            .unwrap()
            .address()
    }

    fn offer(url: String) -> Offer {
        Offer {
            app_id: APP.into(),
            url,
            listed: true,
            signer: Some(signer()),
        }
    }

    #[tokio::test]
    async fn a_kept_statement_answers_while_the_brokers_list_hangs() {
        let server = provider_server(signer(), 300).await;
        let f = kept_fixture(vec![offer(server.url.clone())]).await;
        f.providers.attestor_tls_statement(signer()).await.unwrap();

        f.clock.fetch_add(61, Ordering::SeqCst);
        f.broker.hang.store(true, Ordering::SeqCst);
        let mut calls = Vec::new();
        for _ in 0..100 {
            let providers = f.providers.clone();
            calls.push(tokio::spawn(async move {
                let started = Instant::now();
                let statement = providers.attestor_tls_statement(signer()).await;
                (started.elapsed(), statement)
            }));
        }
        let checked =
            tokio::time::timeout(Duration::from_secs(2), futures::future::join_all(calls)).await;
        let checked = checked.expect("no request waits for the broker's list");
        for outcome in checked {
            let (elapsed, statement) = outcome.unwrap();
            assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
            statement.unwrap();
        }
        server.stop();
    }

    #[tokio::test]
    async fn a_statement_loaded_again_skips_the_brokers_list() {
        let server = provider_server(signer(), 30).await;
        let f = kept_fixture(vec![offer(server.url.clone())]).await;
        f.providers.attestor_tls_statement(signer()).await.unwrap();

        f.clock.fetch_add(61, Ordering::SeqCst);
        f.broker.hang.store(true, Ordering::SeqCst);
        let started = Instant::now();
        let reloaded = tokio::time::timeout(
            Duration::from_secs(2),
            f.providers.attestor_tls_statement(signer()),
        )
        .await;
        let reloaded = reloaded.expect("the reload does not wait for the list");
        reloaded.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2), "{started:?}");
        server.stop();
    }

    #[tokio::test]
    async fn a_provider_that_moved_is_asked_at_its_new_url_within_the_same_request() {
        let first = provider_server(signer(), 300).await;
        let f = kept_fixture(vec![offer(first.url.clone())]).await;
        f.providers.check_reports(APP).await.unwrap();

        first.stop();
        let second = provider_server(signer(), 300).await;
        f.broker.set_offers(vec![offer(second.url.clone())]);
        f.clock.fetch_add(11, Ordering::SeqCst);

        f.providers.check_reports(APP).await.unwrap();
        assert_eq!(
            second
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.path.ends_with("/api/attestor-tls"))
                .count(),
            1,
            "the new URL is asked within the same request"
        );
        second.stop();
    }
}

#[cfg(test)]
mod unknown_tests {
    use crate::broker::{BrokerApi, Offer, ProviderDirectory};
    use crate::broker_http::standin::{Handler, Reaction, Standin};
    use crate::broker_http::{ListBroker, Providers, ProvidersHooks, ProvidersSettings};
    use crate::identity::NowFn;
    use crate::types::SealId;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const CHAIN_ID: u64 = 16602;
    const REGISTRY: Address = Address::repeat_byte(0x79);
    const APP: &str = "app-a";

    fn movable_clock() -> (Arc<AtomicI64>, NowFn) {
        let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let time = time.clone();
            Arc::new(move || time.load(Ordering::SeqCst))
        };
        (time, now)
    }

    struct UnknownSpki(B256);

    #[async_trait::async_trait]
    impl crate::broker_http::OwnTlsSpki for UnknownSpki {
        async fn spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
        async fn reread_spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
    }

    struct UnknownFixture {
        providers: Arc<Providers>,
        broker: Arc<ListBroker>,
        server: Standin,
        server_signer: Arc<Mutex<Address>>,
        server_key: Arc<Mutex<PrivateKeySigner>>,
        clock: Arc<AtomicI64>,
    }

    async fn unknown_fixture() -> UnknownFixture {
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
        let server_signer = Arc::new(Mutex::new(key.address()));
        let server_key = Arc::new(Mutex::new(key));
        let signer_for_body = server_signer.clone();
        let keys_for_body = server_key.clone();
        let handler: Handler = Arc::new(move |recorded| {
            if recorded.path.ends_with("/api/info") {
                return Reaction::Answer {
                    status: 200,
                    body: format!(
                        "{{\"app_id\":\"{APP}\",\"provider_address\":\"{:#x}\"}}",
                        *signer_for_body.lock().unwrap()
                    )
                    .into_bytes(),
                };
            }
            if recorded.path.ends_with("/api/attestor-tls") {
                let key = keys_for_body.lock().unwrap().clone();
                let now = chrono::Utc::now().timestamp() as u64;
                return Reaction::Answer {
                    status: 200,
                    body: crate::mocks::signed_attestor_tls(
                        &key,
                        CHAIN_ID,
                        REGISTRY,
                        &[B256::repeat_byte(1)],
                        now,
                        now + 300,
                    ),
                };
            }
            Reaction::Answer {
                status: 404,
                body: b"unseen".to_vec(),
            }
        });
        let server = Standin::start(handler).await;
        let key = server_key.lock().unwrap().clone();
        let offers = vec![Offer {
            app_id: APP.into(),
            url: server.url.clone(),
            listed: true,
            signer: Some(key.address()),
        }];
        let broker = Arc::new(ListBroker::new(offers));
        let (clock, now) = movable_clock();
        let hooks = ProvidersHooks {
            resolve_app: None,
            app_info: None,
            own_spki: Arc::new(UnknownSpki(B256::repeat_byte(1))),
            now,
        };
        let providers = Arc::new(Providers::new(
            broker.clone(),
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings::default(),
        ));
        UnknownFixture {
            providers,
            broker,
            server,
            server_signer,
            server_key,
            clock,
        }
    }

    #[tokio::test]
    async fn ten_thousand_unknown_addresses_cost_one_list_and_no_memory() {
        let f = unknown_fixture().await;
        let before = f.providers.directory_sizes();
        let service = crate::sandbox::AdminSigner::from_priv([0x42; 32]).unwrap();
        let _ = service;
        for n in 0..10_000u32 {
            let mut bytes = [0u8; 20];
            bytes[..4].copy_from_slice(&n.to_be_bytes());
            let address = Address::from(bytes);
            assert_eq!(
                f.providers.attestor_tls_statement(address).await,
                Err(crate::attestor_tls::RelayError::UnknownProvider),
                "{address:#x}"
            );
        }
        assert_eq!(f.broker.lists.load(Ordering::SeqCst), 1);
        assert_eq!(before, f.providers.directory_sizes());
        f.server.stop();
    }

    #[tokio::test]
    async fn a_listing_without_a_signer_serves_after_ready_named_it() {
        let f = unknown_fixture().await;
        let signer = f.server_signer.lock().unwrap().clone();
        f.broker.set_offers(vec![Offer {
            app_id: APP.into(),
            url: f.server.url.clone(),
            listed: true,
            signer: None,
        }]);
        f.providers.ready().await.unwrap();
        let statement = f.providers.attestor_tls_statement(signer).await;
        let statement = statement.unwrap();
        let parsed = crate::attestor_tls::Statement::parse(&statement).unwrap();
        parsed
            .verify(
                signer,
                CHAIN_ID,
                REGISTRY,
                chrono::Utc::now().timestamp() as u64,
            )
            .unwrap();
        f.server.stop();
    }

    #[tokio::test]
    async fn a_new_signer_replaces_the_old_one() {
        let f = unknown_fixture().await;
        let old = f.server_signer.lock().unwrap().clone();
        assert!(f
            .providers
            .ready()
            .await
            .unwrap()
            .contains(&APP.to_string()));
        f.providers.attestor_tls_statement(old).await.unwrap();

        let new_key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x66)).unwrap();
        *f.server_signer.lock().unwrap() = new_key.address();
        *f.server_key.lock().unwrap() = new_key.clone();
        f.clock.fetch_add(241, Ordering::SeqCst);
        f.providers.issuer(APP).await.unwrap();

        assert_eq!(
            f.providers.attestor_tls_statement(old).await,
            Err(crate::attestor_tls::RelayError::UnknownProvider)
        );
        f.providers
            .attestor_tls_statement(new_key.address())
            .await
            .unwrap();
        f.server.stop();
    }

    #[allow(unused)]
    fn unused_seal(seal: SealId) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod cause_tests {
    use crate::broker::{BrokerApi, Offer, ProviderDirectory};
    use crate::broker_http::standin::{Handler, Reaction, Standin};
    use crate::broker_http::{ListBroker, Providers, ProvidersHooks, ProvidersSettings};
    use crate::identity::NowFn;
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const CHAIN_ID: u64 = 16602;
    const REGISTRY: Address = Address::repeat_byte(0x79);
    const APP: &str = "cause-app";

    struct CauseSpki(B256);

    #[async_trait::async_trait]
    impl crate::broker_http::OwnTlsSpki for CauseSpki {
        async fn spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
        async fn reread_spki(&self) -> anyhow::Result<B256> {
            Ok(self.0)
        }
    }

    struct CauseFixture {
        providers: Arc<Providers>,
        broker: Arc<ListBroker>,
        server: Standin,
        good: Arc<AtomicBool>,
        _clock: Arc<AtomicI64>,
    }

    async fn cause_fixture() -> CauseFixture {
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
        let good = Arc::new(AtomicBool::new(false));
        let good_info = good.clone();
        let info_signer = key.address();
        let handler: Handler = Arc::new(move |recorded| {
            if recorded.path.ends_with("/api/attestor-tls") {
                if !good_info.load(Ordering::SeqCst) {
                    return Reaction::Answer {
                        status: 404,
                        body: b"no statement".to_vec(),
                    };
                }
                let now = chrono::Utc::now().timestamp() as u64;
                return Reaction::Answer {
                    status: 200,
                    body: crate::mocks::signed_attestor_tls(
                        &key,
                        CHAIN_ID,
                        REGISTRY,
                        &[B256::repeat_byte(1)],
                        now,
                        now + 300,
                    ),
                };
            }
            Reaction::Answer {
                status: 200,
                body: format!(
                    "{{\"app_id\":\"{APP}\",\"provider_address\":\"{:#x}\"}}",
                    info_signer
                )
                .into_bytes(),
            }
        });
        let server = Standin::start(handler).await;
        let broker = Arc::new(ListBroker::new(vec![Offer {
            app_id: APP.into(),
            url: server.url.clone(),
            listed: true,
            signer: Some(info_signer),
        }]));
        let time = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
        let now: NowFn = {
            let time = time.clone();
            Arc::new(move || time.load(Ordering::SeqCst))
        };
        let hooks = ProvidersHooks {
            resolve_app: None,
            app_info: None,
            own_spki: Arc::new(CauseSpki(B256::repeat_byte(1))),
            now,
        };
        let providers = Arc::new(Providers::new(
            broker.clone(),
            CHAIN_ID,
            REGISTRY,
            hooks,
            ProvidersSettings {
                ..ProvidersSettings::default()
            },
        ));
        CauseFixture {
            providers,
            broker,
            server,
            good,
            _clock: time,
        }
    }

    #[tokio::test]
    async fn ready_names_the_cause_of_the_missing_list() {
        let f = cause_fixture().await;
        f.broker.down.store(true, Ordering::SeqCst);
        let error = f.providers.ready().await.err().expect("ready fails");
        assert!(error.to_string().contains("no list"), "{error:#}");
        f.server.stop();
    }

    #[tokio::test]
    async fn check_reports_carries_the_cause() {
        let f = cause_fixture().await;
        let error = f
            .providers
            .check_reports(APP)
            .await
            .err()
            .expect("the check fails");
        assert!(
            error.to_string().contains("attestor-tls answered 404"),
            "{error:#}"
        );
        f.server.stop();
    }

    #[tokio::test]
    async fn ten_failures_of_the_same_kind_write_one_warning_then_one_success_line() {
        let f = cause_fixture().await;
        for _ in 0..10 {
            assert!(f.providers.check_reports(APP).await.is_err());
        }
        assert_eq!(f.providers.lament_counts().0, 1);
        f.good.store(true, Ordering::SeqCst);
        f.providers.check_reports(APP).await.unwrap();
        let (warnings, successes) = f.providers.lament_counts();
        assert_eq!(warnings, 1, "one line, not ten");
        assert_eq!(successes, 1);
        f.server.stop();
    }
}
