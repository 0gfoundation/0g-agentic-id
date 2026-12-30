use crate::attestor_tls::{check_source, AttestorTlsRelay, RelayError, StatementSource};
use crate::broker::{away, BrokerApi, Offer, ProviderDirectory};
use crate::identity::{broker_client, AttestorDiscovery, NowFn, SandboxServiceIdentity};
use alloy::primitives::{Address, Bytes, B256};
use async_trait::async_trait;
use futures::future::BoxFuture;
use futures::stream::{FuturesUnordered, StreamExt};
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
    pub check_again_secs: i64,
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
            check_again_secs: 30,
            ready_retry_secs: 60,
            ready_budget: Duration::from_secs(10),
            check_timeout: Duration::from_secs(30),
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

/// What the log said last about something that fails: a cause is said once a
/// minute, and its end once.
#[derive(Default)]
struct Trouble {
    said: Mutex<Option<(String, i64)>>,
}

impl Trouble {
    /// True when the log has to say it now.
    fn goes_on(&self, cause: &str, at: i64) -> bool {
        let mut said = self.said.lock().unwrap();
        let recent = said
            .as_ref()
            .is_some_and(|(before, when)| before == cause && at - when < 60);
        if !recent {
            *said = Some((cause.to_string(), at));
        }
        !recent
    }

    /// True when the log said that it fails.
    fn ends(&self) -> bool {
        self.said.lock().unwrap().take().is_some()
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
    trouble: Trouble,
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
    list_trouble: Trouble,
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
        trouble: Trouble::default(),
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
        let first = match fetch_statement(&inner, &state, provider).await {
            Ok(body) => return Ok(body),
            Err(first) => first,
        };
        let tried = state.url.lock().unwrap().clone().unwrap_or_default();
        let newest = Providers::newest_list(&inner).await.ok();
        let moved_to = newest.and_then(|offers| {
            offers
                .into_iter()
                .find(|entry| entry.app_id == state.app_id && entry.url != tried)
                .map(|entry| entry.url)
        });
        match moved_to {
            Some(url) => {
                for known in inner.known.lock().unwrap().values_mut() {
                    if known.app_id == state.app_id {
                        known.url = url.clone();
                    }
                }
                set_url(&state, &url);
            }
            // It may have restarted with a new TLS key.
            None if first.is::<Unanswered>() => {}
            None => return Err(first),
        }
        fetch_statement(&inner, &state, provider)
            .await
            .map_err(|second| second.context(first))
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
                if inner.list_trouble.ends() {
                    tracing::info!("the sandbox broker's list can be read again");
                }
                drop_unused(inner, &offers);
                adopt_urls(inner, &offers);
                Ok(offers)
            }
            Err(cause) => {
                let cause = format!("{cause:#}");
                *inner.offers_cache.lock().unwrap() = Some((None, now(inner)));
                if inner.list_trouble.goes_on(&cause, now(inner)) {
                    tracing::warn!(%cause, "the sandbox broker's list cannot be read");
                }
                *inner.list_error.lock().unwrap() = Some(cause);
                Err(OffersMissing::Unavailable)
            }
        }
    }

    /// The list as it was at most ten seconds ago. Callers that come together
    /// read it once.
    async fn newest_list(inner: &Arc<Inner>) -> Result<Vec<Offer>, OffersMissing> {
        let _flight = inner.offers_flight.lock().await;
        let in_hand = inner.offers_cache.lock().unwrap().clone();
        if let Some((list, at)) = in_hand {
            if now(inner) - at < inner.settings.unknown_addr_ttl_secs {
                return list.ok_or(OffersMissing::Unavailable);
            }
        }
        Self::read_list(inner).await
    }

    /// The provider that signs as `address`. A provider is unknown only when
    /// the newest list has no entry that could be it; an entry that could be
    /// it but cannot be looked up now makes the answer `Unavailable`.
    async fn find_app(
        inner: &Arc<Inner>,
        address: Address,
    ) -> Result<(String, String), RelayError> {
        if let Some(known) = inner.known.lock().unwrap().get(&address) {
            return Ok((known.app_id.clone(), known.url.clone()));
        }
        let missing = |OffersMissing::Unavailable| RelayError::Unavailable;
        let in_hand = Self::offer_list(inner).await.map_err(missing)?;
        if let Some(found) = Self::signing_as(inner, &in_hand, address, Some(address)).await? {
            return Ok(found);
        }
        let newest = Self::newest_list(inner).await.map_err(missing)?;
        // A broker that has just started does not know every signer yet.
        for named in [Some(address), None] {
            if let Some(found) = Self::signing_as(inner, &newest, address, named).await? {
                return Ok(found);
            }
        }
        Err(RelayError::UnknownProvider)
    }

    /// Looks up, all at once, the entries whose signer the list gives as
    /// `named`.
    async fn signing_as(
        inner: &Arc<Inner>,
        offers: &[Offer],
        address: Address,
        named: Option<Address>,
    ) -> Result<Option<(String, String)>, RelayError> {
        let lookups = offers
            .iter()
            .filter(|entry| entry.signer == named)
            .map(|entry| async move {
                let state = state_of(inner, &entry.app_id);
                set_url(&state, &entry.url);
                (entry, identity_of(inner, &state).await)
            });
        let mut unanswered = false;
        for (entry, identity) in futures::future::join_all(lookups).await {
            match identity {
                Ok(identity) if identity.signer == address => {
                    return Ok(Some((entry.app_id.clone(), entry.url.clone())));
                }
                Ok(_) => {}
                Err(_) => unanswered = true,
            }
        }
        if unanswered {
            return Err(RelayError::Unavailable);
        }
        Ok(None)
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
                    let provider = &state_work.app_id;
                    match &cause {
                        Some(cause) if state_work.trouble.goes_on(cause, at) => {
                            tracing::warn!(%provider, %cause, "no container of this provider can reach this attestor");
                        }
                        None if state_work.trouble.ends() => {
                            tracing::info!(%provider, "containers of this provider can reach this attestor again");
                        }
                        _ => {}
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

/// The connection to a provider gave no answer, other than by running into
/// its time limit: asking a provider that hangs again would double the wait.
#[derive(Debug, thiserror::Error)]
#[error("provider {0} did not answer its statement")]
struct Unanswered(String);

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
    let asked = connection
        .client
        .get(format!(
            "{}/api/attestor-tls",
            connection.key.url.trim_end_matches('/')
        ))
        .timeout(inner.settings.fetch_timeout)
        .send()
        .await;
    let response = match asked {
        Ok(response) => response,
        Err(error) => {
            note_provider_no_answer(inner, state, Some(connection.key), false);
            anyhow::ensure!(
                !error.is_timeout(),
                "provider {} did not answer its statement in time",
                state.app_id
            );
            return Err(Unanswered(state.app_id.clone()).into());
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
                list_trouble: Trouble::default(),
                list_error: Mutex::new(None),
            }),
        }
    }

    pub fn into_shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    /// The cause the log named last for this provider, until it works again.
    #[cfg(test)]
    pub(crate) fn said_about(&self, app_id: &str) -> Option<String> {
        let state = self.inner.states.lock().unwrap().get(app_id).cloned()?;
        let said = state.trouble.said.lock().unwrap().clone();
        said.map(|(cause, _)| cause)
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
                return Err(away(anyhow::anyhow!(
                    "the broker's list cannot be had: {cause}"
                )));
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
        let asked = &inner;
        let mut checks: FuturesUnordered<_> = stale
            .iter()
            .map(|state| async move { (state, Self::check_state(asked, state).await) })
            .collect();
        let budget = tokio::time::sleep(inner.settings.ready_budget);
        tokio::pin!(budget);
        // Within the budget a create waits for every provider, after it only
        // for a first one: the only provider may still be looked up.
        while !(budget.is_elapsed() && !ready.is_empty()) {
            tokio::select! {
                ended = checks.next() => match ended {
                    Some((state, true)) => ready.push(state.app_id.clone()),
                    Some((_, false)) => {}
                    None => break,
                },
                _ = &mut budget, if !budget.is_elapsed() => {}
            }
        }
        ready.sort();
        ready.dedup();
        Ok(ready)
    }

    async fn offers_now(&self) -> anyhow::Result<Vec<Offer>> {
        let inner = self.inner.clone();
        let offers = Self::newest_list(&inner)
            .await
            .map_err(|OffersMissing::Unavailable| {
                anyhow::anyhow!("the broker's list cannot be had")
            })?;
        let current = now(&inner);
        let mut checked_any = false;
        let mut held: Vec<(Offer, Option<i64>)> = Vec::new();
        for offer in offers.into_iter().filter(|offer| offer.listed) {
            let state = state_of(&inner, &offer.app_id);
            set_url(&state, &offer.url);
            let checks = state.checks.lock().unwrap();
            if checks.last_ok.is_some() || checks.last_fail.is_some() {
                checked_any = true;
            }
            held.push((offer, checks.last_ok));
        }
        let mut said = Vec::new();
        for (mut offer, last_ok) in held {
            if let Some(checked) = last_ok {
                if current - checked >= inner.settings.ready_stale_secs {
                    continue;
                }
            } else if checked_any {
                continue;
            }
            offer.snapshots.sort_by(|a, b| a.name.cmp(&b.name));
            said.push(offer);
        }
        Ok(said)
    }

    async fn check_listed(&self) {
        let inner = self.inner.clone();
        // Without a list there is nobody to check; the directory logs why.
        let Ok(offers) = Self::offer_list(&inner).await else {
            return;
        };
        let current = now(&inner);
        let states: Vec<Arc<ProviderState>> = offers
            .iter()
            .filter(|entry| entry.listed)
            .map(|entry| {
                let state = state_of(&inner, &entry.app_id);
                set_url(&state, &entry.url);
                state
            })
            .filter(|state| {
                let checked = state.checks.lock().unwrap().last_ok;
                !checked.is_some_and(|at| current - at < inner.settings.check_again_secs)
            })
            .collect();
        futures::future::join_all(states.iter().map(|state| Self::check_state(&inner, state)))
            .await;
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
    /// How often the list was asked for, and how often it was given.
    pub(crate) asked: std::sync::atomic::AtomicUsize,
    pub(crate) lists: std::sync::atomic::AtomicUsize,
    pub(crate) down: std::sync::atomic::AtomicBool,
    pub(crate) hang: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl ListBroker {
    pub(crate) fn new(offers: Vec<crate::broker::Offer>) -> Self {
        Self {
            offers: std::sync::Mutex::new(offers),
            asked: std::sync::atomic::AtomicUsize::new(0),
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
    async fn relay_account(
        &self,
        _envelope: &crate::types::SandboxEnvelope,
    ) -> anyhow::Result<(u16, String)> {
        Err(anyhow::anyhow!("not used"))
    }
    async fn offers(&self) -> anyhow::Result<Vec<crate::broker::Offer>> {
        use std::sync::atomic::Ordering;
        self.asked.fetch_add(1, Ordering::SeqCst);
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
    use super::ProviderSource;
    use crate::attestor_tls::StatementSource;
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
    mod what_a_create_gets;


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
        Bytes(usize),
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
                    Serve::Bytes(size) => Reaction::Answer {
                        status: 200,
                        body: vec![b' '; size],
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
            snapshots: Vec::new(),
        }
    }

    fn priced(app_id: &str, hourly: i64, stopped: i64) -> Offer {
        Offer {
            app_id: app_id.into(),
            url: format!("https://{app_id}.test"),
            listed: true,
            signer: Some(prov_signer()),
            snapshots: vec![crate::broker::SnapshotOffer {
                name: "agentdna-base".into(),
                image_hash:
                    "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932".into(),
                hourly_micros: Some(hourly),
                stopped_hourly_micros: Some(stopped),
            }],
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
                check_timeout: Duration::from_secs(10),
                ready_budget: Duration::from_secs(2),
                info_timeout: Duration::from_secs(4),
                fetch_timeout: Duration::from_secs(4),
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

    fn source(f: &Fixture, app_id: &str) -> ProviderSource {
        ProviderSource {
            providers: Arc::downgrade(&f.providers.inner),
            app_id: app_id.into(),
        }
    }

    #[tokio::test]
    async fn a_provider_that_moved_is_asked_where_the_newest_list_has_it() {
        let key = provider_key(0x55);
        let old = provider_server("app-a", key.clone(), Serve::None).await;
        let new = provider_server("app-a", key.clone(), Serve::Statement(300)).await;
        let at = |server: &Standin| vec![offer("app-a", key.address(), server.url.clone(), true)];
        let f = fixture(at(&old)).await;
        assert_eq!(f.providers.ready().await.unwrap(), Vec::<String>::new());
        assert_eq!(fetches(&old), 1);
        f.broker.set_offers(at(&new));
        f.clock.fetch_add(11, Ordering::SeqCst);
        let statement = f.providers.attestor_tls_statement(key.address()).await;
        verify_statement(&statement.unwrap(), &key);
        assert_eq!((fetches(&old), fetches(&new)), (2, 1));
        old.stop();
        new.stop();
    }

    #[tokio::test]
    async fn a_list_that_cannot_be_read_is_asked_for_once_in_ten_seconds() {
        let key = provider_key(0x55);
        let server = provider_server("app-a", key.clone(), Serve::None).await;
        let f = fixture(vec![offer(
            "app-a",
            key.address(),
            server.url.clone(),
            true,
        )])
        .await;
        let source = source(&f, "app-a");
        for (secs, down, asked) in [
            (0, false, 1),
            (11, true, 2),
            (0, true, 2),
            (9, true, 2),
            (1, true, 3),
        ] {
            f.clock.fetch_add(secs, Ordering::SeqCst);
            f.broker.down.store(down, Ordering::SeqCst);
            source.fetch(key.address()).await.unwrap_err();
            assert_eq!(f.broker.asked.load(Ordering::SeqCst), asked, "{secs}");
        }
        server.stop();
    }

    #[tokio::test]
    async fn no_statement_is_fetched_for_a_signer_the_provider_does_not_have() {
        let key = provider_key(0x55);
        let server = provider_server("app-a", key.clone(), Serve::Statement(300)).await;
        let f = fixture(vec![offer(
            "app-a",
            key.address(),
            server.url.clone(),
            true,
        )])
        .await;
        let source = source(&f, "app-a");
        let error = source.fetch(Address::repeat_byte(0x66)).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("changed its signer"),
            "{error:#}"
        );
        assert_eq!(fetches(&server), 0);
        source.fetch(key.address()).await.unwrap();
        server.stop();
    }

    #[tokio::test]
    async fn a_statement_longer_than_any_real_one_is_not_read_to_its_end() {
        let most = crate::attestor_tls::MAX_BODY_BYTES;
        for (size, taken) in [(most, true), (most + 1, false), (64 * most, false)] {
            let key = provider_key(0x55);
            let server = provider_server("app-a", key.clone(), Serve::Bytes(size)).await;
            let f = fixture(vec![offer(
                "app-a",
                key.address(),
                server.url.clone(),
                true,
            )])
            .await;
            let fetched = source(&f, "app-a").fetch(key.address()).await;
            assert_eq!(fetched.is_ok(), taken, "{size}");
            server.stop();
        }
    }

    #[tokio::test]
    async fn offers_now_keeps_the_ready_listed_providers_only() {
        let key_a = provider_key(0x61);
        let server_a = provider_server("prov-a", key_a.clone(), Serve::Statement(300)).await;
        let from_a = crate::broker::Offer {
            app_id: "prov-a".into(),
            url: server_a.url.clone(),
            listed: true,
            signer: Some(key_a.address()),
            snapshots: vec![crate::broker::SnapshotOffer {
                name: "agentdna-base".into(),
                image_hash:
                    "sha256:b8962527eba2514f05f4b768cdf34953d2595ef515084563f956fa600357c932".into(),
                hourly_micros: Some(15000),
                stopped_hourly_micros: Some(600),
            }],
        };
        let never_checked = priced("prov-b", 30000, 1200);
        let unlisted = offer("prov-c", prov_signer(), "https://prov-c.test".into(), false);
        let f = fixture(vec![from_a.clone(), never_checked, unlisted]).await;
        f.providers.check_listed().await;
        let said = f.providers.offers_now().await.unwrap();
        assert_eq!(said, vec![from_a], "only the one that answered its check");
        assert!(said.iter().all(|offer| offer.listed));
        assert_eq!(
            f.log.info_reads.load(Ordering::SeqCst),
            0,
            "no provider is asked"
        );
        server_a.stop();
    }

    #[tokio::test]
    async fn while_nobody_was_checked_all_listed_providers_count() {
        let f = fixture(vec![
            priced("prov-a", 15000, 600),
            priced("prov-b", 30000, 1200),
            offer("prov-c", prov_signer(), "https://prov-c.test".into(), false),
        ])
        .await;
        let said = f.providers.offers_now().await.unwrap();
        assert_eq!(
            said.iter()
                .map(|offer| offer.app_id.as_str())
                .collect::<Vec<_>>(),
            ["prov-a", "prov-b"],
            "no check has happened, so every listed one counts"
        );
        assert_eq!(f.log.info_reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_thousand_readers_at_once_read_the_brokers_list_once() {
        let f = fixture(vec![priced("prov-a", 15000, 600)]).await;
        let providers = f.providers.clone();
        let readers = (0..1000)
            .map(|_| {
                let providers = providers.clone();
                tokio::spawn(async move { providers.offers_now().await })
            })
            .collect::<Vec<_>>();
        let mut answered = 0usize;
        for reader in readers {
            let said = reader.await.unwrap().unwrap();
            if said.len() == 1 {
                answered += 1;
            }
        }
        assert_eq!(answered, 1000);
        assert_eq!(f.broker.asked.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_list_the_broker_does_not_give_is_an_error() {
        let f = fixture(vec![]).await;
        f.broker.down.store(true, Ordering::SeqCst);
        assert!(f.providers.offers_now().await.is_err());
    }

    #[tokio::test]
    async fn a_provider_off_the_list_is_forgotten_an_hour_after_its_last_use() {
        let (key_a, key_b) = (provider_key(0x55), provider_key(0x56));
        let server_a = provider_server("app-a", key_a.clone(), Serve::Statement(300)).await;
        let server_b = provider_server("app-b", key_b.clone(), Serve::Statement(300)).await;
        let a = offer("app-a", key_a.address(), server_a.url.clone(), true);
        let b = offer("app-b", key_b.address(), server_b.url.clone(), true);
        let f = fixture(vec![a.clone(), b]).await;
        assert_eq!(f.providers.ready().await.unwrap(), ["app-a", "app-b"]);
        assert_eq!(f.providers.directory_sizes(), [2, 2]);
        f.broker.set_offers(vec![a]);
        for (secs, known) in [(3599, 2), (60, 1)] {
            f.clock.fetch_add(secs, Ordering::SeqCst);
            assert_eq!(f.providers.ready().await.unwrap(), ["app-a"]);
            assert_eq!(f.providers.directory_sizes(), [known, known], "{secs}");
        }
        server_a.stop();
        server_b.stop();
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
        assert!(started.elapsed() < Duration::from_secs(3), "{started:?}");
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
        assert!(started.elapsed() < Duration::from_secs(8), "{started:?}");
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
    use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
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
        /// When the chain says the app was registered.
        registered_at: Arc<AtomicU64>,
        clock: Arc<AtomicI64>,
    }

    async fn restart_fixture(url: String, lease: i64) -> RestartFixture {
        restart_fixture_waiting(url, lease, Duration::from_secs(5)).await
    }

    async fn restart_fixture_waiting(
        url: String,
        lease: i64,
        fetch_timeout: Duration,
    ) -> RestartFixture {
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
        let registered_at = Arc::new(AtomicU64::new(1_700_000_000));
        let registered = registered_at.clone();
        let app_info = Arc::new(move |_app_id: String| {
            let at = registered.load(Ordering::SeqCst);
            Box::pin(async move { Ok((at, Address::repeat_byte(0x42))) })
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
            snapshots: Vec::new(),
        }]));
        let providers = Arc::new(Providers::new(
            broker,
            CHAIN_ID,
            REGISTRY,
            hooks,
            crate::broker_http::ProvidersSettings {
                check_timeout: Duration::from_secs(10),
                info_timeout: Duration::from_secs(5),
                fetch_timeout,
                lookup_cap: Duration::from_secs(5),
                ..crate::broker_http::ProvidersSettings::default()
            },
        ));
        RestartFixture {
            providers,
            resolves,
            pins,
            registered_at,
            clock,
        }
    }

    fn provider_handler() -> Handler {
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap();
        let statement = statement_body(&key, 300);
        let app = PROV.to_string();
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
    async fn no_statement_is_fetched_from_who_says_it_is_another_provider() {
        let stranger = Address::repeat_byte(0x99);
        for (app_id, signer) in [("another-app", prov_signer()), (PROV, stranger)] {
            let answers = provider_handler();
            let handler: Handler = Arc::new(move |recorded| {
                if recorded.path.ends_with("/api/info") {
                    let body = info_body(app_id, signer);
                    return Reaction::Answer { status: 200, body };
                }
                answers(recorded)
            });
            let server = Standin::start_tls(handler, CERT_A, KEY_A).await;
            let f = restart_fixture(server.url.clone(), 400).await;
            let error = f.providers.check_reports(PROV).await.unwrap_err();
            assert!(
                format!("{error:#}").contains("names another app"),
                "{error:#}"
            );
            assert_eq!(server.count(), 1, "{app_id} {signer}: only /api/info");
            server.stop();
        }
    }

    #[tokio::test]
    async fn an_app_that_was_registered_again_is_not_the_one_the_resolver_names() {
        let f = restart_fixture("https://127.0.0.1:1".into(), 400).await;
        assert_eq!(
            f.providers.issuer(PROV).await.unwrap().provider,
            prov_signer()
        );
        f.clock.fetch_add(400, Ordering::SeqCst);
        f.registered_at.fetch_add(1, Ordering::SeqCst);
        let error = f.providers.issuer(PROV).await.unwrap_err();
        assert!(format!("{error:#}").contains("app instance"), "{error:#}");
    }

    #[tokio::test]
    async fn a_provider_that_restarts_with_a_new_key_is_found_again_within_the_same_check() {
        let server_a = Standin::start_tls(provider_handler(), CERT_A, KEY_A).await;
        let f = restart_fixture(server_a.url.clone(), 400).await;
        f.providers.check_reports(PROV).await.unwrap();

        let addr = server_a.addr;
        server_a.stop();
        let server_b =
            Standin::start_tls_at(provider_handler(), &addr.to_string(), CERT_B, KEY_B).await;
        *f.pins.lock().unwrap() = PIN_B;

        f.providers.check_reports(PROV).await.unwrap();
        assert_eq!(f.resolves.load(Ordering::SeqCst), 2);

        server_b.stop();
    }

    #[tokio::test]
    async fn a_provider_that_hangs_is_asked_once() {
        let answers = provider_handler();
        let hangs = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hangs_now = hangs.clone();
        let handler: Handler = Arc::new(move |recorded| {
            if hangs_now.load(Ordering::SeqCst) && recorded.path.ends_with("/api/attestor-tls") {
                return Reaction::Hang;
            }
            answers(recorded)
        });
        let server = Standin::start_tls(handler, CERT_A, KEY_A).await;
        let f = restart_fixture_waiting(server.url.clone(), 400, Duration::from_secs(1)).await;
        f.providers.check_reports(PROV).await.unwrap();
        let before = server.count();
        hangs.store(true, Ordering::SeqCst);
        let started = Instant::now();
        assert!(f.providers.check_reports(PROV).await.is_err());
        assert!(started.elapsed() < Duration::from_secs(5), "{started:?}");
        assert_eq!(server.count() - before, 1);
        server.stop();
    }

    #[tokio::test]
    async fn a_resolver_that_still_names_the_old_key_gets_an_error_and_no_request() {
        let server_a = Standin::start_tls(provider_handler(), CERT_A, KEY_A).await;
        let f = restart_fixture(server_a.url.clone(), 60).await;
        f.providers.check_reports(PROV).await.unwrap();
        let addr = server_a.addr;
        server_a.stop();
        let server_b =
            Standin::start_tls_at(provider_handler(), &addr.to_string(), CERT_B, KEY_B).await;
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
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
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
        /// A statement that takes this long: the provider has to look this
        /// attestor up first.
        Late(Duration),
        /// A statement once this is true, 503 before.
        Once(Arc<AtomicBool>),
    }

    async fn provider_server(app_id: &str, key: PrivateKeySigner, serve: Serve) -> Standin {
        let app = app_id.to_string();
        let lease = match serve {
            Serve::Statement(lease) => lease,
            Serve::Hang | Serve::Late(_) | Serve::Once(_) => 300,
        };
        let now = chrono::Utc::now().timestamp() as u64;
        let statement = crate::mocks::signed_attestor_tls(
            &key,
            CHAIN_ID,
            REGISTRY,
            &[B256::repeat_byte(1)],
            now,
            now + lease,
        );
        let handler: Handler = Arc::new(move |recorded| {
            if recorded.path.ends_with("/api/info") {
                return Reaction::Answer {
                    status: 200,
                    body: info_body(&app, key.address()),
                };
            }
            if recorded.path.ends_with("/api/attestor-tls") {
                let (status, body) = match &serve {
                    Serve::Hang => return Reaction::Hang,
                    Serve::Late(after) => {
                        return Reaction::Late {
                            after: *after,
                            body: statement.clone(),
                        }
                    }
                    Serve::Once(up) if !up.load(Ordering::SeqCst) => (503, Vec::new()),
                    Serve::Statement(_) | Serve::Once(_) => (200, statement.clone()),
                };
                return Reaction::Answer { status, body };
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
        broker: Arc<ListBroker>,
        clock: Arc<AtomicI64>,
        _log: Arc<HookLog>,
    }

    async fn ready_fixture(offers: Vec<Offer>) -> ReadyFixture {
        let limits = ProvidersSettings {
            check_timeout: Duration::from_secs(3),
            ready_budget: Duration::from_secs(1),
            info_timeout: Duration::from_secs(2),
            fetch_timeout: Duration::from_secs(2),
            ..ProvidersSettings::default()
        };
        ready_fixture_with(offers, limits).await
    }

    async fn ready_fixture_with(offers: Vec<Offer>, settings: ProvidersSettings) -> ReadyFixture {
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
            broker.clone(),
            CHAIN_ID,
            REGISTRY,
            hooks,
            settings,
        ));
        ReadyFixture {
            providers,
            broker,
            clock,
            _log: log,
        }
    }

    fn listed(app_id: &str, server: &Standin, byte: u8) -> Offer {
        Offer {
            app_id: app_id.into(),
            url: server.url.clone(),
            listed: true,
            signer: Some(key(byte).address()),
            snapshots: Vec::new(),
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
    async fn a_provider_that_takes_no_orders_is_never_ready() {
        let good = provider_server("good", key(0x55), Serve::Statement(300)).await;
        let stopped = provider_server("stopped", key(0x56), Serve::Statement(300)).await;
        let offer = |app_id: &str, server: &Standin, byte: u8| Offer {
            app_id: app_id.into(),
            url: server.url.clone(),
            listed: app_id == "good",
            signer: Some(key(byte).address()),
            snapshots: Vec::new(),
        };
        let offers = vec![offer("good", &good, 0x55), offer("stopped", &stopped, 0x56)];
        let f = ready_fixture(offers).await;
        assert_eq!(f.providers.ready().await.unwrap(), ["good"]);
        assert_eq!((fetches(&good), fetches(&stopped)), (1, 0));
        good.stop();
        stopped.stop();
    }

    #[tokio::test]
    async fn a_create_waits_for_a_hanging_provider_no_longer_than_its_budget() {
        let good = provider_server("good", key(0x55), Serve::Statement(300)).await;
        let hangs = provider_server("hangs", key(0x56), Serve::Hang).await;
        let offer = |app_id: &str, server: &Standin, byte: u8| Offer {
            app_id: app_id.into(),
            url: server.url.clone(),
            listed: true,
            signer: Some(key(byte).address()),
            snapshots: Vec::new(),
        };
        let offers = vec![offer("good", &good, 0x55), offer("hangs", &hangs, 0x56)];
        let limits = ProvidersSettings {
            ready_budget: Duration::from_millis(500),
            ..ProvidersSettings::default()
        };
        let f = ready_fixture_with(offers, limits).await;
        let started = Instant::now();
        assert_eq!(f.providers.ready().await.unwrap(), ["good"]);
        assert!(started.elapsed() < Duration::from_secs(5), "{started:?}");
        good.stop();
        hangs.stop();
    }

    /// The first look at a provider after the attestor's start: a cold scan
    /// takes seconds to verify a node, for this attestor and for the provider.
    #[tokio::test]
    async fn a_create_waits_for_the_only_provider_however_slow_the_first_look_is() {
        let late = Serve::Late(Duration::from_millis(600));
        let only = provider_server("only", key(0x55), late).await;
        let limits = ProvidersSettings {
            ready_budget: Duration::from_millis(100),
            ..ProvidersSettings::default()
        };
        let f = ready_fixture_with(vec![listed("only", &only, 0x55)], limits).await;
        assert_eq!(f.providers.ready().await.unwrap(), ["only"]);
        only.stop();
    }

    #[tokio::test]
    async fn once_its_budget_is_over_a_create_takes_the_first_that_answers() {
        let late = Serve::Late(Duration::from_millis(600));
        let slow = provider_server("slow", key(0x55), late).await;
        let hangs = provider_server("hangs", key(0x56), Serve::Hang).await;
        let limits = ProvidersSettings {
            ready_budget: Duration::from_millis(100),
            ..ProvidersSettings::default()
        };
        let offers = vec![listed("slow", &slow, 0x55), listed("hangs", &hangs, 0x56)];
        let f = ready_fixture_with(offers, limits).await;
        let started = Instant::now();
        assert_eq!(f.providers.ready().await.unwrap(), ["slow"]);
        assert!(started.elapsed() < Duration::from_secs(5), "{started:?}");
        slow.stop();
        hangs.stop();
    }

    #[tokio::test]
    async fn a_create_waits_no_longer_than_one_check_when_nobody_answers() {
        let hangs = provider_server("hangs", key(0x55), Serve::Hang).await;
        let limits = ProvidersSettings {
            ready_budget: Duration::from_millis(100),
            check_timeout: Duration::from_millis(500),
            ..ProvidersSettings::default()
        };
        let f = ready_fixture_with(vec![listed("hangs", &hangs, 0x55)], limits).await;
        let started = Instant::now();
        assert!(f.providers.ready().await.unwrap().is_empty());
        let took = started.elapsed();
        assert!(took > Duration::from_millis(400), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        hangs.stop();
    }

    #[test]
    fn a_check_has_the_time_its_lookup_and_its_question_may_take() {
        let limits = ProvidersSettings::default();
        assert!(limits.check_timeout >= limits.lookup_cap + limits.fetch_timeout);
    }

    #[tokio::test]
    async fn no_create_waits_for_what_the_minute_has_checked() {
        let good = provider_server("good", key(0x55), Serve::Statement(300)).await;
        let stopped = provider_server("stopped", key(0x56), Serve::Statement(300)).await;
        let offers = vec![
            listed("good", &good, 0x55),
            Offer {
                listed: false,
                snapshots: Vec::new(),
                ..listed("stopped", &stopped, 0x56)
            },
        ];
        let f = ready_fixture(offers).await;
        f.providers.check_listed().await;
        assert_eq!((fetches(&good), fetches(&stopped)), (1, 0));
        assert_eq!(f.providers.ready().await.unwrap(), ["good"]);
        assert_eq!(fetches(&good), 1, "ready has nobody left to ask");

        f.providers.check_listed().await;
        assert_eq!(fetches(&good), 1, "somebody else has just asked");
        f.clock.fetch_add(58, Ordering::SeqCst);
        f.providers.check_listed().await;
        assert_eq!(fetches(&good), 2, "the next minute asks again");

        f.clock.fetch_add(299, Ordering::SeqCst);
        assert_eq!(f.providers.ready().await.unwrap(), ["good"]);
        assert_eq!(fetches(&good), 2, "a late minute keeps no create waiting");
        good.stop();
        stopped.stop();
    }

    #[tokio::test]
    async fn a_provider_that_is_back_takes_orders_after_the_next_minute() {
        let up = Arc::new(AtomicBool::new(false));
        let server = provider_server("back", key(0x55), Serve::Once(up.clone())).await;
        let f = ready_fixture(vec![listed("back", &server, 0x55)]).await;
        f.providers.check_listed().await;
        up.store(true, Ordering::SeqCst);
        assert!(f.providers.ready().await.unwrap().is_empty());
        f.clock.fetch_add(58, Ordering::SeqCst);
        f.providers.check_listed().await;
        assert_eq!(f.providers.ready().await.unwrap(), ["back"]);
        server.stop();
    }

    #[tokio::test]
    async fn without_a_list_the_minute_checks_nobody() {
        let good = provider_server("good", key(0x55), Serve::Statement(300)).await;
        let f = ready_fixture(vec![listed("good", &good, 0x55)]).await;
        f.broker.down.store(true, Ordering::SeqCst);
        f.providers.check_listed().await;
        assert_eq!(fetches(&good), 0);
        good.stop();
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
                snapshots: Vec::new(),
            },
            Offer {
                app_id: "good-2".into(),
                url: good_2.url.clone(),
                listed: true,
                signer: Some(key(0x56).address()),
                snapshots: Vec::new(),
            },
            Offer {
                app_id: "hangs".into(),
                url: hangs.url.clone(),
                listed: true,
                signer: Some(key(0x57).address()),
                snapshots: Vec::new(),
            },
        ])
        .await;

        let started = Instant::now();
        assert_eq!(
            f.providers.ready().await.unwrap(),
            vec!["good-1".to_string(), "good-2".to_string()]
        );
        assert!(started.elapsed() < Duration::from_secs(5), "{started:?}");

        tokio::time::sleep(Duration::from_millis(2500)).await;
        let started = Instant::now();
        assert_eq!(
            f.providers.ready().await.unwrap(),
            vec!["good-1".to_string(), "good-2".to_string()]
        );
        assert!(started.elapsed() < Duration::from_millis(900), "{started:?}");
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
                check_timeout: Duration::from_secs(10),
                info_timeout: Duration::from_secs(5),
                fetch_timeout: Duration::from_secs(5),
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
            snapshots: Vec::new(),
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
            tokio::time::timeout(Duration::from_secs(10), futures::future::join_all(calls)).await;
        let checked = checked.expect("no request waits for the broker's list");
        for outcome in checked {
            let (elapsed, statement) = outcome.unwrap();
            assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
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
        let reloaded = tokio::time::timeout(
            Duration::from_secs(10),
            f.providers.attestor_tls_statement(signer()),
        )
        .await;
        let reloaded = reloaded.expect("the reload does not wait for the list");
        reloaded.unwrap();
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
    use alloy::primitives::{Address, B256};
    use alloy::signers::local::PrivateKeySigner;
    use std::sync::atomic::{AtomicI64, Ordering};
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
            snapshots: Vec::new(),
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
            snapshots: Vec::new(),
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

    fn unnamed(f: &UnknownFixture) -> Offer {
        Offer {
            app_id: APP.into(),
            url: f.server.url.clone(),
            listed: true,
            signer: None,
            snapshots: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_provider_the_broker_let_in_a_moment_ago_is_served() {
        let f = unknown_fixture().await;
        let signer = *f.server_signer.lock().unwrap();
        let named = Offer {
            signer: Some(signer),
            snapshots: Vec::new(),
            ..unnamed(&f)
        };
        f.broker.set_offers(vec![]);
        assert_eq!(
            f.providers.attestor_tls_statement(signer).await,
            Err(crate::attestor_tls::RelayError::UnknownProvider)
        );
        f.broker.set_offers(vec![named]);
        f.clock.fetch_add(9, Ordering::SeqCst);
        assert_eq!(
            f.providers.attestor_tls_statement(signer).await,
            Err(crate::attestor_tls::RelayError::UnknownProvider)
        );
        assert_eq!(f.broker.lists.load(Ordering::SeqCst), 1);
        f.clock.fetch_add(1, Ordering::SeqCst);
        f.providers.attestor_tls_statement(signer).await.unwrap();
        assert_eq!(f.broker.lists.load(Ordering::SeqCst), 2);
        f.server.stop();
    }

    #[tokio::test]
    async fn an_old_list_that_cannot_be_read_again_calls_nobody_unknown() {
        let f = unknown_fixture().await;
        let nobody = Address::repeat_byte(0x66);
        assert_eq!(
            f.providers.attestor_tls_statement(nobody).await,
            Err(crate::attestor_tls::RelayError::UnknownProvider)
        );
        f.broker.down.store(true, Ordering::SeqCst);
        f.clock.fetch_add(11, Ordering::SeqCst);
        assert_eq!(
            f.providers.attestor_tls_statement(nobody).await,
            Err(crate::attestor_tls::RelayError::Unavailable)
        );
        f.server.stop();
    }

    #[tokio::test]
    async fn a_listed_provider_that_cannot_be_looked_up_is_not_unknown() {
        for signer_known in [true, false] {
            let f = unknown_fixture().await;
            let signer = *f.server_signer.lock().unwrap();
            f.broker.set_offers(vec![Offer {
                signer: signer_known.then_some(signer),
                snapshots: Vec::new(),
                ..unnamed(&f)
            }]);
            f.server.stop();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(
                f.providers.attestor_tls_statement(signer).await,
                Err(crate::attestor_tls::RelayError::Unavailable),
                "the list names its signer: {signer_known}"
            );
        }
    }

    #[tokio::test]
    async fn a_listing_without_a_signer_serves_at_the_first_request() {
        let f = unknown_fixture().await;
        let signer = *f.server_signer.lock().unwrap();
        f.broker.set_offers(vec![unnamed(&f)]);
        f.providers.attestor_tls_statement(signer).await.unwrap();
        assert_eq!(
            f.providers
                .attestor_tls_statement(Address::repeat_byte(0x66))
                .await,
            Err(crate::attestor_tls::RelayError::UnknownProvider)
        );
        f.server.stop();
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
            snapshots: Vec::new(),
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
        assert!(
            error.downcast_ref::<crate::broker::BrokerAway>().is_some(),
            "{error:?}"
        );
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
    async fn the_log_names_the_cause_until_the_provider_works_again() {
        let f = cause_fixture().await;
        assert_eq!(f.providers.said_about(APP), None);
        assert!(f.providers.check_reports(APP).await.is_err());
        let cause = f.providers.said_about(APP).expect("a cause");
        assert!(cause.contains("attestor-tls answered 404"), "{cause}");
        f.good.store(true, Ordering::SeqCst);
        f.providers.check_reports(APP).await.unwrap();
        assert_eq!(f.providers.said_about(APP), None);
        f.server.stop();
    }

    #[test]
    fn a_cause_is_said_once_a_minute_and_its_end_once() {
        let trouble = super::Trouble::default();
        assert!(!trouble.ends());
        assert!(trouble.goes_on("no answer", 100));
        assert!(!trouble.goes_on("no answer", 159));
        assert!(trouble.goes_on("no answer", 160));
        assert!(trouble.goes_on("another", 161));
        assert!(trouble.ends());
        assert!(!trouble.ends());
        assert!(trouble.goes_on("another", 162));
    }
}
