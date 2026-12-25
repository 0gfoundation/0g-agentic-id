//! Which of the two ways a sandbox call goes: to the deposit provider
//! (`sandbox::HttpSandbox`) or to the sandbox broker (`broker::AccountWay`).
//!
//! A create goes where its envelope says, a sandbox where it was created
//! ([`Placement`]). The deposit provider checks a relayed envelope itself; the
//! broker never sees one, so what the provider would check is checked here.

use crate::attestor_tls::RelayError;
use crate::broker::{never_left, AccountWay, InMemoryPlacementRepo, Placement, PlacementRepo};
use crate::identity::{NowFn, SandboxServiceIdentity};
use crate::sandbox::{verify_envelope, CanonicalSignedMessage, SandboxError, SandboxGrant};
use crate::traits::{CryptoModule, SandboxClient};
use crate::types::{SandboxCreateResponse, SandboxEnvelope, SandboxInfo, SealId};
use alloy::primitives::Address;
use async_trait::async_trait;
use base64::Engine as _;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// What a create of the account way checks of this attestor itself, as
/// `HttpSandbox::create` does on the deposit way: never start a container
/// this attestor could no longer provision.
#[async_trait]
pub trait ProvisionGuard: Send + Sync {
    async fn still_trusted(&self) -> anyhow::Result<()>;
}

pub struct StillTrustedByChain {
    discovery: Arc<crate::identity::AttestorDiscovery>,
}

impl StillTrustedByChain {
    pub fn new(discovery: Arc<crate::identity::AttestorDiscovery>) -> Arc<Self> {
        Arc::new(Self { discovery })
    }
}

#[async_trait]
impl ProvisionGuard for StillTrustedByChain {
    async fn still_trusted(&self) -> anyhow::Result<()> {
        self.discovery.snapshot().await.map(drop)
    }
}

/// How far ahead a signed request may expire, as 0g-sandbox has it.
const LONGEST_REQUEST_SECS: i64 = 300;
/// Whoever has to know who the broker is waits no longer than this.
const SELLER_WAITS: Duration = Duration::from_secs(10);
/// A request about a deposit sandbox does not wait longer than this to learn
/// that it names the broker.
const DEPOSIT_WAY_WAITS: Duration = Duration::from_secs(2);
/// A page that shows the broker's signer waits this long for it, keeps what it
/// learned and asks again after a failure.
const SIGNER_WAITS: Duration = Duration::from_secs(2);
const SIGNER_KEPT: Duration = Duration::from_secs(60);
const SIGNER_ASKED_AGAIN: Duration = Duration::from_secs(5);

/// The owner envelopes that already bought their one call to the broker.
#[async_trait]
pub trait SpentEnvelopes: Send + Sync {
    /// False when `wallet` has used `nonce` before. One atomic write.
    async fn spend(&self, wallet: Address, nonce: &str, expires_at: i64) -> anyhow::Result<bool>;
    async fn is_spent(&self, wallet: Address, nonce: &str) -> anyhow::Result<bool>;
}

pub struct InMemorySpentEnvelopes(
    Mutex<HashMap<(Address, String), i64>>,
    Box<dyn Fn() -> i64 + Send + Sync>,
);

impl Default for InMemorySpentEnvelopes {
    fn default() -> Self {
        Self(
            Mutex::new(HashMap::new()),
            Box::new(|| chrono::Utc::now().timestamp()),
        )
    }
}

impl InMemorySpentEnvelopes {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The database's clock differs from the worker's; the twin takes one,
    /// so a test can age a spent envelope.
    pub fn with_now(now: impl Fn() -> i64 + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self(Mutex::new(HashMap::new()), Box::new(now)))
    }
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

#[async_trait]
impl SpentEnvelopes for InMemorySpentEnvelopes {
    async fn spend(&self, wallet: Address, nonce: &str, expires_at: i64) -> anyhow::Result<bool> {
        let now = (self.1)();
        let mut spent = self.0.lock().unwrap();
        spent.retain(|_, expires| *expires + crate::placements::SPENT_ENVELOPE_GRACE_SECS > now);
        let expired = |row: &i64| *row <= now;
        let fresh = spent.get(&(wallet, nonce.to_string())).is_none_or(expired);
        if fresh {
            spent.insert((wallet, nonce.to_string()), expires_at);
        }
        Ok(fresh)
    }

    async fn is_spent(&self, wallet: Address, nonce: &str) -> anyhow::Result<bool> {
        let now = (self.1)();
        let mut spent = self.0.lock().unwrap();
        spent.retain(|_, expires| *expires + crate::placements::SPENT_ENVELOPE_GRACE_SECS > now);
        Ok(spent
            .get(&(wallet, nonce.to_string()))
            .is_some_and(|expires| *expires > now))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Deposit,
    Account,
}

/// Why no seller is asked. A route finds it with `downcast_ref`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The envelope names the seller of the other way.
    WrongSeller,
    NotThePayer(Address),
    /// The broker cannot be authenticated now, or is no longer the configured
    /// one.
    Unavailable(String),
    /// The signed request itself does not pass.
    Request(&'static str),
    /// The request bought its one call already, and arrived a second time.
    UsedAlready,
}

impl Refused {
    /// The `error` of a route's answer.
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongSeller => "wrong_seller",
            Self::NotThePayer(_) => "not_the_payer",
            Self::Unavailable(_) => "sandbox_broker_unavailable",
            Self::Request(_) | Self::UsedAlready => "bad_request",
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongSeller => f.write_str(
                "this sandbox is paid another way than the signed request says; refresh and sign again",
            ),
            Self::NotThePayer(payer) => write!(
                f,
                "only the wallet that pays for this sandbox can start it ({payer}); reset the agent to run it on your own account"
            ),
            Self::Unavailable(why) => f.write_str(why),
            Self::Request(why) => f.write_str(why),
            Self::UsedAlready => f.write_str(USED_ALREADY),
        }
    }
}

impl std::error::Error for Refused {}

/// A refusal as the deposit way reports it to the worker: what is wrong with
/// the signed request is a [`SandboxError`] that "was not sent", so its owner
/// signs again; anything else is a plain error. The [`Refused`] travels
/// beneath it, so a reader of the chain can have its words.
fn not_sent(op: &str, error: anyhow::Error) -> anyhow::Error {
    match error.downcast::<Refused>() {
        Ok(Refused::Unavailable(why)) => anyhow::Error::new(Refused::Unavailable(why)),
        Ok(refused) => {
            let message = refused.to_string();
            anyhow::Error::new(refused).context(SandboxError {
                op: op.into(),
                status: None,
                message,
            })
        }
        Err(other) => other,
    }
}

/// One call an owner signed for.
#[derive(Clone, Copy, Debug)]
pub enum Signed<'a> {
    Create,
    Start(&'a Placement),
    Stop(&'a Placement),
}

impl Signed<'_> {
    fn action(&self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Start(_) => "start",
            Self::Stop(_) => "stop",
        }
    }

    fn sandbox_id(&self) -> &str {
        match self {
            Self::Create => "",
            Self::Start(placement) | Self::Stop(placement) => &placement.sandbox_id,
        }
    }
}

#[derive(Clone)]
struct Account {
    app_id: String,
    way: AccountWay,
    /// The answer of [`SandboxWays::signer_shown`] and how long it stands.
    shown: Arc<tokio::sync::Mutex<Option<(Instant, Option<Address>)>>>,
}

impl Clone for SandboxWays {
    fn clone(&self) -> Self {
        Self {
            deposit_provider: Mutex::new(*self.deposit_provider.lock().unwrap()),
            deposit: self.deposit.clone(),
            account: self.account.clone(),
            placements: self.placements.clone(),
            spent: self.spent.clone(),
            crypto: self.crypto.clone(),
            notes: self.notes.clone(),
            guard: self.guard.clone(),
            public_ports: self.public_ports.clone(),
            attestor_public_url: self.attestor_public_url.clone(),
            extra_env: self.extra_env.clone(),
            image_hashes: self.image_hashes.clone(),
            silent: self.silent.clone(),
            clock: self.clock.clone(),
        }
    }
}

pub struct SandboxWays {
    deposit: Arc<dyn SandboxClient>,
    account: Option<Account>,
    placements: Arc<dyn PlacementRepo>,
    spent: Arc<dyn SpentEnvelopes>,
    crypto: Option<Arc<dyn CryptoModule>>,
    notes: Option<Arc<dyn crate::placements::CreateNotes>>,
    guard: Option<Arc<dyn ProvisionGuard>>,
    public_ports: Vec<u16>,
    attestor_public_url: String,
    extra_env: Vec<(String, String)>,
    image_hashes: BTreeMap<String, String>,
    deposit_provider: Mutex<Option<Address>>,
    silent: Arc<Mutex<BTreeMap<String, i64>>>,
    clock: NowFn,
}

impl SandboxWays {
    /// `broker` is the configured one (`Config::sandbox_broker`) with its app
    /// id. Without one the placements stay in force: nobody can be asked about
    /// those sandboxes then, and nobody else is.
    pub fn new(
        deposit: Arc<dyn SandboxClient>,
        broker: Option<(String, AccountWay)>,
        placements: Arc<dyn PlacementRepo>,
        spent: Arc<dyn SpentEnvelopes>,
    ) -> Self {
        Self {
            deposit,
            account: broker.map(|(app_id, way)| Account {
                app_id,
                way,
                shown: Default::default(),
            }),
            placements,
            spent,
            crypto: None,
            notes: None,
            guard: None,
            public_ports: Vec::new(),
            attestor_public_url: String::new(),
            extra_env: Vec::new(),
            image_hashes: BTreeMap::new(),
            deposit_provider: Mutex::new(None),
            silent: Arc::new(Mutex::new(BTreeMap::new())),
            clock: crate::identity::unix_now_fn(),
        }
    }

    /// A clock of its own for the memory of silent providers, so a test can
    /// shorten the minute.
    pub fn with_clock(mut self, clock: NowFn) -> Self {
        self.clock = clock;
        self
    }

    /// The address the deposit provider had at its last successful
    /// discovery, kept up to date from then on. A request that names it is the
    /// deposit provider's whatever the broker does, and a TLS statement for it
    /// goes to the deposit client; every other address goes to the directory
    /// first, so a deposit provider that is down stops no container of another
    /// provider.
    pub fn with_deposit_provider(self, provider: Address) -> Self {
        self.remember_deposit_provider(provider);
        self
    }

    fn remember_deposit_provider(&self, provider: Address) {
        *self.deposit_provider.lock().unwrap() = Some(provider);
    }

    fn is_deposit_provider(&self, named: Address) -> bool {
        *self.deposit_provider.lock().unwrap() == Some(named)
    }

    /// Checks an owner envelope's signature before the broker is asked.
    pub fn with_crypto(mut self, crypto: Arc<dyn CryptoModule>) -> Self {
        self.crypto = Some(crypto);
        self
    }

    /// Where the notes of creates are kept until they are settled.
    pub fn with_notes(mut self, notes: Arc<dyn crate::placements::CreateNotes>) -> Self {
        self.notes = Some(notes);
        self
    }

    /// The attestor's own check before it starts a container.
    pub fn with_provision_guard(mut self, guard: Arc<dyn ProvisionGuard>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// What every create body this attestor signs carries, on either way:
    /// the public-port allowlist and the environment it hands containers.
    pub fn with_create_body(
        mut self,
        public_ports: Vec<u16>,
        attestor_public_url: String,
        extra_env: Vec<(String, String)>,
    ) -> Self {
        self.public_ports = public_ports;
        self.attestor_public_url = attestor_public_url;
        self.extra_env = extra_env;
        self
    }

    /// `ATTESTOR_SANDBOX_IMAGE_HASHES`: a snapshot named here is asked for
    /// by its image instead.
    pub fn with_image_hashes(mut self, image_hashes: BTreeMap<String, String>) -> Self {
        self.image_hashes = image_hashes;
        self
    }

    pub fn deposit_only(deposit: Arc<dyn SandboxClient>) -> Self {
        Self::new(
            deposit,
            None,
            Arc::new(InMemoryPlacementRepo::default()),
            InMemorySpentEnvelopes::new(),
        )
    }

    /// None while no broker is configured.
    pub fn account(&self) -> Option<&AccountWay> {
        self.account.as_ref().map(|account| &account.way)
    }

    /// The signer that a client about to sign for the broker names, None while
    /// nobody can say. Whoever asks waits two seconds at most, however many
    /// ask at once and whoever of them leaves; a lookup that takes longer goes
    /// on for the next one. While nobody can verify the broker it is the last
    /// one known: a stop signed for it still counts.
    pub async fn signer_shown(&self) -> Option<Address> {
        let account = self.account.as_ref()?;
        let (shown, broker) = (account.shown.clone(), account.way.broker.clone());
        let answer = tokio::spawn(async move {
            // Held for two seconds at most, and what it leaves stands longer.
            let mut shown = shown.lock().await;
            if let Some((until, signer)) = *shown {
                if Instant::now() < until {
                    return signer;
                }
            }
            let lookup = tokio::spawn(async move { broker.known_identity().await });
            let signer = match tokio::time::timeout(SIGNER_WAITS, lookup).await {
                Ok(Ok(Ok(identity))) => Some(identity.signer).filter(|signer| !signer.is_zero()),
                _ => None,
            };
            let stands = match signer {
                Some(_) => SIGNER_KEPT,
                None => SIGNER_ASKED_AGAIN,
            };
            *shown = Some((Instant::now() + stands, signer));
            signer
        });
        answer.await.ok()?
    }

    pub async fn placement(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
        self.placements.get(sandbox_id).await
    }

    pub async fn placements(
        &self,
        sandbox_ids: &[String],
    ) -> anyhow::Result<HashMap<String, Placement>> {
        self.placements.get_many(sandbox_ids).await
    }

    /// Whom to ask about a placed sandbox: the broker it was bought at.
    pub fn account_of(&self, placement: &Placement) -> anyhow::Result<&AccountWay> {
        match &self.account {
            Some(account) if account.app_id == placement.broker_app_id => Ok(&account.way),
            _ => Err(Refused::Unavailable(format!(
                "this sandbox was bought at the sandbox broker {}, which is not the one in use",
                placement.broker_app_id
            ))
            .into()),
        }
    }

    /// The way of a create: to the broker exactly when the envelope names it.
    /// `Refused::Unavailable` when nobody can say whom it names.
    pub async fn way_of_create(&self, signed: &CanonicalSignedMessage) -> anyhow::Result<Way> {
        let (Some(account), Some(named)) = (&self.account, named_seller(signed)) else {
            return Ok(Way::Deposit);
        };
        self.seller(&account.way, named).await
    }

    /// Asks both sellers at once and waits for neither when the other has
    /// settled it, and nobody where the last known deposit provider is named:
    /// one that is down does not hold up the other's customers.
    async fn seller(&self, account: &AccountWay, named: Address) -> anyhow::Result<Way> {
        if self.is_deposit_provider(named) {
            return Ok(Way::Deposit);
        }
        let settled = async {
            let broker = account.broker.identity();
            let deposit = self.service_identity();
            tokio::pin!(broker, deposit);
            let (mut unknown, mut not_deposit) = (None, false);
            loop {
                tokio::select! {
                    identity = &mut broker, if unknown.is_none() => match identity {
                        Ok(broker) if broker.signer == named => return Ok(Way::Account),
                        Ok(_) => return Ok(Way::Deposit),
                        Err(error) => unknown = Some(error),
                    },
                    identity = &mut deposit, if !not_deposit => match identity {
                        Ok(Some((provider, _))) if provider == named => return Ok(Way::Deposit),
                        _ => not_deposit = true,
                    },
                    else => break,
                }
            }
            Err(unknown.unwrap_or_else(|| anyhow::anyhow!("neither seller answered")))
        };
        let way = match tokio::time::timeout(SELLER_WAITS, settled).await {
            Ok(way) => way,
            Err(_) => Err(anyhow::anyhow!("no answer in time")),
        };
        way.map_err(|error| {
            tracing::warn!(%error, %named, "sandbox broker not authenticated; a create names neither seller for certain");
            Refused::Unavailable(BROKER_UNAVAILABLE.into()).into()
        })
    }

    /// For a route, before it takes on a create whose signature it verified.
    pub async fn check_create(
        &self,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
    ) -> anyhow::Result<Way> {
        let way = self.way_of_create(signed).await?;
        if way == Way::Account {
            check_request(envelope, envelope.wallet_address, signed, Signed::Create)?;
            self.check_unspent(envelope, signed).await?;
        }
        Ok(way)
    }

    /// Whether a create as this payer signed it would find a provider: one of
    /// the offers the directory holds now carries the image for no more than
    /// the signed price, among the providers the payer named. A price or a
    /// list that is not known counts as yes: the broker decides.
    pub async fn offered(&self, signed: &CanonicalSignedMessage) -> anyhow::Result<bool> {
        let Some(account) = &self.account else {
            return Ok(false);
        };
        let Some(max) = signed
            .payload
            .get("max_hourly_micros")
            .and_then(serde_json::Value::as_i64)
        else {
            return Ok(true);
        };
        let offers = match account.way.providers.offers_now().await {
            Ok(offers) => offers,
            Err(_) => return Ok(true),
        };
        let named = named_providers(&signed.payload).ok().flatten();
        let asked = self.asked_for(&signed.payload);
        for offer in offers {
            if named
                .as_ref()
                .is_some_and(|named| !named.contains(&offer.app_id))
            {
                continue;
            }
            for snapshot_offer in offer.snapshots.iter().filter(|entry| fits(&asked, entry)) {
                match snapshot_offer.hourly_micros {
                    None => return Ok(true),
                    Some(hourly) if hourly <= max => return Ok(true),
                    Some(_) => {}
                }
            }
        }
        Ok(false)
    }

    /// What an agent costs on the account way now, from the list the
    /// directory holds: the lowest hourly price among all the snapshots a
    /// create could get, the stopped price of the same one, and how many
    /// providers have one. Nobody offers it: both prices None, zero
    /// providers.
    pub async fn what_an_hour_costs(
        &self,
        snapshot: &str,
    ) -> anyhow::Result<crate::broker::HoursPriced> {
        let Some(account) = &self.account else {
            anyhow::bail!("this attestor has no sandbox broker");
        };
        let offers = account.way.providers.offers_now().await?;
        let asked = self.asked_for(&serde_json::json!({ "snapshot": snapshot }));
        let mut fitting: Vec<&crate::broker::SnapshotOffer> = Vec::new();
        let mut providers = 0usize;
        for offer in &offers {
            let before = fitting.len();
            fitting.extend(offer.snapshots.iter().filter(|entry| fits(&asked, entry)));
            providers += usize::from(fitting.len() > before);
        }
        let cheapest = fitting
            .into_iter()
            .min_by_key(|found| found.hourly_micros.unwrap_or(i64::MAX));
        Ok(crate::broker::HoursPriced {
            hourly_micros: cheapest.and_then(|found| found.hourly_micros),
            stopped_hourly_micros: cheapest.and_then(|found| found.stopped_hourly_micros),
            providers,
        })
    }

    /// The client the worker's passes use: the same as [`SandboxWays`], except
    /// that `get_sandbox` about a sandbox of a provider app that did not
    /// answer a moment ago fails at once, so one silent provider delays only
    /// its own agents.
    pub fn for_passes(self: &Arc<Self>) -> Arc<dyn SandboxClient> {
        Arc::new(ForPasses { ways: self.clone() })
    }

    fn silence_of(&self, provider_app: &str) -> Option<i64> {
        let now = (self.clock)();
        let silent = self.silent.lock().unwrap();
        match silent.get(provider_app) {
            Some(until) if now < *until => Some(*until),
            _ => None,
        }
    }

    /// An answer of the broker about a sandbox of `provider_app`: a silent
    /// provider (502 provider_unreachable, 504, no answer) is remembered for
    /// a minute; any other answer ends the memory.
    fn note_provider_answer(&self, provider_app: &str, answer: &anyhow::Result<Option<SandboxInfo>>) {
        let mut silent = self.silent.lock().unwrap();
        let now = (self.clock)();
        let remembered = match answer {
            Ok(_) => false,
            Err(error) => {
                if let Some(refused) = error.downcast_ref::<crate::broker::BrokerError>() {
                    (refused.status == 502 && refused.code == "provider_unreachable")
                        || refused.status == 504
                } else {
                    error.downcast_ref::<crate::broker::NoAnswer>().is_some()
                }
            }
        };
        if remembered {
            silent.insert(provider_app.into(), now + SILENT_PROVIDER_SECS);
        } else {
            silent.remove(provider_app);
        }
    }

    /// A create's payload as the broker gets it: a snapshot that
    /// `ATTESTOR_SANDBOX_IMAGE_HASHES` names is asked for by its image.
    fn asked_for(&self, payload: &serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        let mut asked = payload.as_object().cloned().unwrap_or_default();
        let known = asked
            .get("snapshot")
            .and_then(|name| name.as_str())
            .and_then(|name| self.image_hashes.get(name));
        if let Some(hash) = known {
            asked.remove("snapshot");
            asked.insert("image_hash".into(), serde_json::Value::String(hash.clone()));
        }
        asked
    }

    /// For whoever gives something up for a create before sending it: whether
    /// the request can still buy anything. It was checked when it was taken
    /// on, but may have run out or been used since.
    pub async fn check_create_again(&self, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        if self.account.is_none() {
            return Ok(());
        }
        let signed = read_signed(envelope)?;
        self.check_create(envelope, &signed).await.map(drop)
    }

    /// How much of its validity a reset still needs when it starts: the
    /// stop of the old sandbox and the create of the new one both run under
    /// the one signature.
    pub const RESET_NEEDS_SECS: i64 = 45;

    /// Whether a reset may go ahead before anything is given up for it
    /// (§6): the request still fits and is unspent, it is valid for
    /// [`Self::RESET_NEEDS_SECS`] more seconds, and a ready provider, among
    /// those the payer named, offers the image for no more than the signed
    /// price. An envelope of the deposit way needs nothing of this.
    pub async fn look_before_reset(&self, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        let Some(account) = &self.account else {
            return Ok(());
        };
        let signed = read_signed(envelope)?;
        if self.way_of_create(&signed).await? == Way::Deposit {
            return Ok(());
        }
        self.check_create(envelope, &signed).await.map(drop)?;
        anyhow::ensure!(
            signed.expires_at > chrono::Utc::now().timestamp() + Self::RESET_NEEDS_SECS,
            Refused::Request(
                "the signed request is nearly used up; a reset needs it valid for 45 more seconds; sign again"
            )
        );
        // Waits for the first provider to answer, so that `offered` below
        // counts the ready ones only; an error while the list cannot be had.
        account.way.providers.ready().await?;
        if self.offered(&signed).await? {
            return Ok(());
        }
        let mut at_any_price = signed;
        at_any_price.payload["max_hourly_micros"] = i64::MAX.into();
        anyhow::bail!(crate::broker::BrokerError {
            op: "create",
            status: 409,
            code: "no_provider".into(),
            detail: String::new(),
            excluded_max_hourly: self.offered(&at_any_price).await?.into(),
        })
    }

    /// For a route, before it takes on a start or stop whose signature it
    /// verified. `Some` = a sandbox of the account way, and the envelope fits.
    pub async fn check_start_stop(
        &self,
        sandbox_id: &str,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
        start: bool,
    ) -> anyhow::Result<Option<Placement>> {
        self.check_start_stop_for(envelope.wallet_address, sandbox_id, envelope, signed, start)
            .await
    }

    /// The same where the envelope's signer acts for `wallet`, which signed a
    /// delegation: only the payer lets somebody spend the payer's money.
    pub async fn check_start_stop_for(
        &self,
        wallet: Address,
        sandbox_id: &str,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
        start: bool,
    ) -> anyhow::Result<Option<Placement>> {
        let Some(placement) = self.placements.get(sandbox_id).await? else {
            if signed.expires_at <= chrono::Utc::now().timestamp() {
                return Err(Refused::Request(
                    "the signed request has expired; sign again",
                )
                .into());
            }
            if let (Some(account), Some(named)) = (&self.account, named_seller(signed)) {
                let seller = self.seller(&account.way, named);
                if let Ok(Ok(Way::Account)) = tokio::time::timeout(DEPOSIT_WAY_WAITS, seller).await
                {
                    return Err(Refused::WrongSeller.into());
                }
            }
            return Ok(None);
        };
        let call = if start {
            Signed::Start(&placement)
        } else {
            Signed::Stop(&placement)
        };
        self.check_seller(self.account_of(&placement)?, signed, call)
            .await?;
        check_request(envelope, wallet, signed, call)?;
        if start {
            self.check_unspent(envelope, signed).await?;
        }
        Ok(Some(placement))
    }

    /// Everything the broker cannot check, right before it is asked. After `Ok`
    /// the envelope is spent: the broker is asked once, whatever comes of it.
    /// What the signed request itself gets wrong is a [`SandboxError`] that
    /// "was not sent"; anything else is a plain error.
    pub async fn admit(
        &self,
        envelope: &SandboxEnvelope,
        call: Signed<'_>,
        crypto: &dyn CryptoModule,
    ) -> anyhow::Result<CanonicalSignedMessage> {
        let not_sent = |error| not_sent(call.action(), error);
        let account = match call {
            Signed::Create => self.account().ok_or_else(|| {
                anyhow::anyhow!("this attestor has no sandbox broker; pay from a deposit")
            })?,
            Signed::Start(placement) | Signed::Stop(placement) => {
                self.account_of(placement).map_err(not_sent)?
            }
        };
        let signed = verify_envelope(envelope, crypto).map_err(|error| SandboxError {
            op: call.action().into(),
            status: None,
            message: error.to_string(),
        })?;
        self.check_seller(account, &signed, call)
            .await
            .map_err(not_sent)?;
        check_request(envelope, envelope.wallet_address, &signed, call)
            .map_err(|error| not_sent(error.into()))?;
        if matches!(call, Signed::Create | Signed::Start(_))
            && !self
                .spent
                .spend(envelope.wallet_address, &signed.nonce, signed.expires_at)
                .await?
        {
            return Err(not_sent(ALREADY_USED.into()));
        }
        Ok(signed)
    }

    /// The worker spends a stop envelope right after its signer was
    /// authorized and before anything else is done with it: one signature
    /// buys one stop, on either way, also when the agent turns out to be
    /// stopped already.
    pub async fn spend_stop(
        &self,
        envelope: &SandboxEnvelope,
    ) -> anyhow::Result<CanonicalSignedMessage> {
        let signed = read_signed(envelope)?;
        if !self
            .spent
            .spend(envelope.wallet_address, &signed.nonce, signed.expires_at)
            .await?
        {
            return Err(not_sent("stop", ALREADY_USED.into()));
        }
        Ok(signed)
    }

    /// The api's own question about a stop, after its checks: whether the
    /// signature bought its call already, on either way.
    pub async fn stop_is_spent(
        &self,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
    ) -> anyhow::Result<()> {
        if self
            .spent
            .is_spent(envelope.wallet_address, &signed.nonce)
            .await?
        {
            return Err(Refused::UsedAlready.into());
        }
        Ok(())
    }

    async fn check_seller(
        &self,
        account: &AccountWay,
        signed: &CanonicalSignedMessage,
        call: Signed<'_>,
    ) -> anyhow::Result<()> {
        let identity = match call {
            Signed::Stop(_) => account.broker.known_identity(),
            Signed::Create | Signed::Start(_) => account.broker.identity(),
        };
        let broker = tokio::time::timeout(SELLER_WAITS, identity)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer in time")))
            .map_err(|error| {
                tracing::warn!(%error, "sandbox broker not authenticated");
                Refused::Unavailable(BROKER_UNAVAILABLE.into())
            })?;
        anyhow::ensure!(
            named_seller(signed) == Some(broker.signer),
            Refused::WrongSeller
        );
        Ok(())
    }

    async fn check_unspent(
        &self,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
    ) -> anyhow::Result<()> {
        if self
            .spent
            .is_spent(envelope.wallet_address, &signed.nonce)
            .await?
        {
            return Err(ALREADY_USED.into());
        }
        Ok(())
    }
}

/// Whether an offer has everything a create asks for: the snapshot's name, the
/// image's hash, or both. One that names neither leaves it to the broker.
fn fits(
    asked: &serde_json::Map<String, serde_json::Value>,
    offer: &crate::broker::SnapshotOffer,
) -> bool {
    [("snapshot", &offer.name), ("image_hash", &offer.image_hash)]
        .into_iter()
        .all(|(field, has)| match asked.get(field) {
            None | Some(serde_json::Value::Null) => true,
            Some(value) => value
                .as_str()
                .is_some_and(|value| value.is_empty() || value == has),
        })
}

pub const BROKER_UNAVAILABLE: &str = "the sandbox broker is not available right now; try again";
const SILENT_PROVIDER_SECS: i64 = 60;
const PROVIDER_SILENT: &str = "the sandbox's provider did not answer a moment ago";
/// The one sentence of a request that arrived twice, on the wire and in the
/// worker's log.
pub const USED_ALREADY: &str = "the signed request was used already; sign again";
const ALREADY_USED: Refused = Refused::UsedAlready;

fn named_seller(signed: &CanonicalSignedMessage) -> Option<Address> {
    signed.provider.as_deref().and_then(|s| s.parse().ok())
}

/// The rules of 0g-sandbox's own middleware for a signed request, and that
/// only the payer starts a sandbox (`wallet` asks, or lets somebody ask). Who
/// is named as `provider` and whether the nonce is new are asked elsewhere:
/// they need the network or the database.
fn check_request(
    envelope: &SandboxEnvelope,
    wallet: Address,
    signed: &CanonicalSignedMessage,
    call: Signed<'_>,
) -> Result<(), Refused> {
    check_request_envelope(envelope, signed, call.action())?;
    if signed.resource_id != call.sandbox_id() {
        return Err(Refused::Request(match call {
            Signed::Create => "a signed create names no sandbox",
            _ => crate::sandbox::NOT_CURRENT_SANDBOX,
        }));
    }
    if let Signed::Start(placement) = call {
        if wallet != placement.payer {
            return Err(Refused::NotThePayer(placement.payer));
        }
    }
    if let Signed::Create = call {
        named_providers(&signed.payload)?;
        max_hourly_of(&signed.payload)?;
    }
    Ok(())
}

fn check_request_envelope(
    envelope: &SandboxEnvelope,
    signed: &CanonicalSignedMessage,
    action: &str,
) -> Result<(), Refused> {
    let now = chrono::Utc::now().timestamp();
    if signed.expires_at <= now {
        return Err(Refused::Request(
            "the signed request has expired; sign again",
        ));
    }
    if signed.expires_at > now + LONGEST_REQUEST_SECS {
        return Err(Refused::Request(
            "the signed request may be valid for 5 minutes at most; sign again",
        ));
    }
    if has_type(envelope) {
        return Err(Refused::Request("the signed message is not a request"));
    }
    if signed.action != action {
        return Err(Refused::Request("the signed request is for something else"));
    }
    if signed.nonce.is_empty() || signed.nonce.len() > 128 {
        return Err(Refused::Request(
            "the signed request needs a nonce of 1 to 128 bytes",
        ));
    }
    Ok(())
}

/// A message with a `type` was signed for something that is no request, however
/// many fields of one it also has.
fn has_type(envelope: &SandboxEnvelope) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(envelope.signed_message_b64.as_bytes())
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_none_or(|message| message.get("type").is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_mocks::{account_way, MockBroker, MockProviders, BROKER_APP, BROKER_SIGNER};
    use crate::mocks::{signed_request, MockSandbox};
    use crate::types::{SandboxCreateResponse, SandboxInfo, SealId};
    use serde_json::json;
    use std::sync::atomic::Ordering;

    const DEPOSIT: Address = Address::repeat_byte(0xd0);
    const OWNER: [u8; 32] = [7; 32];
    const OTHER: [u8; 32] = [8; 32];

    /// The deposit provider: `Some` answers at once, `None` never. Counts the
    /// looks at a sandbox.
    struct Deposit(
        Option<anyhow::Result<Address, String>>,
        Arc<std::sync::atomic::AtomicUsize>,
    );

    #[async_trait]
    impl SandboxClient for Deposit {
        async fn service_identity(&self) -> anyhow::Result<Option<(Address, String)>> {
            match &self.0 {
                Some(Ok(provider)) => Ok(Some((*provider, "https://deposit.test".into()))),
                Some(Err(error)) => anyhow::bail!("{error}"),
                None => std::future::pending().await,
            }
        }
        async fn create(
            &self,
            seal_id: SealId,
            envelope: &SandboxEnvelope,
            ticket: Option<&str>,
        ) -> anyhow::Result<SandboxCreateResponse> {
            MockSandbox.create(seal_id, envelope, ticket).await
        }
        async fn start(&self, _: SealId, _: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!()
        }
        async fn stop(&self, _: SealId, _: &SandboxEnvelope) -> anyhow::Result<()> {
            unreachable!()
        }
        async fn admin_delete(&self, _: &str) -> anyhow::Result<()> {
            unreachable!()
        }
        async fn get_sandbox(&self, id: &str) -> anyhow::Result<Option<SandboxInfo>> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok((id == "deposit-sbx").then(|| SandboxInfo {
                id: id.into(),
                state: "started".into(),
                desired_state: None,
                stop_reason: None,
            }))
        }
        async fn grant_lookup(
            &self,
            _: Address,
            _: Address,
        ) -> anyhow::Result<Option<crate::sandbox::SandboxGrant>> {
            unreachable!()
        }
        async fn relay_grant(
            &self,
            _: &SandboxEnvelope,
            _: Option<&str>,
            _: bool,
        ) -> anyhow::Result<(u16, String)> {
            unreachable!()
        }
        async fn start_as_app(&self, _: SealId, _: &str) -> anyhow::Result<()> {
            unreachable!()
        }
        async fn stop_as_app(&self, _: SealId, _: &str) -> anyhow::Result<()> {
            unreachable!()
        }
    }

    struct World {
        ways: Arc<SandboxWays>,
        broker: Arc<MockBroker>,
        providers: Arc<MockProviders>,
        placements: Arc<InMemoryPlacementRepo>,
        clock: Arc<std::sync::atomic::AtomicI64>,
        deposit_looks: Arc<std::sync::atomic::AtomicUsize>,
        crypto: crate::crypto::RealCrypto,
    }

    fn movable_clock() -> (Arc<std::sync::atomic::AtomicI64>, crate::identity::NowFn) {
        let clock = Arc::new(std::sync::atomic::AtomicI64::new(
            chrono::Utc::now().timestamp(),
        ));
        let now: crate::identity::NowFn = {
            let clock = clock.clone();
            Arc::new(move || clock.load(std::sync::atomic::Ordering::SeqCst))
        };
        (clock, now)
    }

    fn world_with(deposit: Option<anyhow::Result<Address, String>>) -> World {
        let (clock, now) = movable_clock();
        let broker = MockBroker::new();
        let providers = MockProviders::new();
        let placements = Arc::new(InMemoryPlacementRepo::default());
        let deposit_looks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        World {
            ways: Arc::new(
                SandboxWays::new(
                    Arc::new(Deposit(deposit, deposit_looks.clone())),
                    Some((BROKER_APP.into(), account_way(broker.clone(), providers.clone()))),
                    placements.clone(),
                    InMemorySpentEnvelopes::new(),
                )
                .with_crypto(Arc::new(crate::crypto::RealCrypto::new_for_test([0; 32])))
                .with_clock(now),
            ),
            broker,
            providers,
            placements,
            clock,
            deposit_looks,
            crypto: crate::crypto::RealCrypto::new_for_test([0; 32]),
        }
    }

    fn world() -> World {
        world_with(Some(Ok(DEPOSIT)))
    }

    fn placed(id: &str, payer: [u8; 32]) -> Placement {
        Placement {
            sandbox_id: id.into(),
            broker_app_id: BROKER_APP.into(),
            seal_id: SealId::repeat_byte(1),
            payer: signed_request(&payer, json!({})).wallet_address,
            provider_app_id: "provider-app".into(),
            preview_urls: Default::default(),
            hourly_micros: None,
            stopped_hourly_micros: None,
        }
    }

    /// A request as the SDK signs it, with `changes` over it (null removes).
    fn request(
        key: &[u8; 32],
        action: &str,
        id: &str,
        changes: serde_json::Value,
    ) -> SandboxEnvelope {
        let mut message = json!({
            "action": action,
            "expires_at": chrono::Utc::now().timestamp() + 180,
            "nonce": "n-1",
            "payload": {"snapshot": "s", "max_hourly_micros": 20000},
            "provider": format!("{BROKER_SIGNER:#x}"),
            "resource_id": id,
        });
        for (name, value) in changes.as_object().unwrap() {
            if value.is_null() {
                message.as_object_mut().unwrap().remove(name);
            } else {
                message[name] = value.clone();
            }
        }
        signed_request(key, message)
    }

    fn read(envelope: &SandboxEnvelope) -> CanonicalSignedMessage {
        verify_envelope(envelope, &crate::crypto::RealCrypto::new_for_test([0; 32])).unwrap()
    }

    fn refusal<T: std::fmt::Debug>(result: anyhow::Result<T>) -> Refused {
        let error = result.unwrap_err();
        error
            .downcast_ref::<Refused>()
            .unwrap_or_else(|| panic!("not a refusal: {error}"))
            .clone()
    }

    fn priced_offer(
        app_id: &str,
        name: &str,
        image: &str,
        hourly: Option<i64>,
    ) -> crate::broker::Offer {
        crate::broker::Offer {
            app_id: app_id.into(),
            url: format!("https://{app_id}.test"),
            listed: true,
            signer: None,
            snapshots: vec![crate::broker::SnapshotOffer {
                name: name.into(),
                image_hash: image.into(),
                hourly_micros: hourly,
                stopped_hourly_micros: Some(200),
            }],
        }
    }

    fn create_payload(payload: serde_json::Value) -> SandboxEnvelope {
        signed_request(
            &OWNER,
            json!({
                "action": "create",
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": "n-price",
                "payload": payload,
                "provider": format!("{BROKER_SIGNER:#x}"),
                "resource_id": "",
            }),
        )
    }

    const PRICE_UNNAMED: &str =
        "the signed request names no highest price per hour (max_hourly_micros); look at the price and sign again";

    #[tokio::test]
    async fn a_create_without_a_highest_price_the_payer_signed_is_refused() {
        let w = world();
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"snapshot": "s"}),
            serde_json::json!({"snapshot": "s", "max_hourly_micros": 0}),
            serde_json::json!({"snapshot": "s", "max_hourly_micros": -1}),
            serde_json::json!({"snapshot": "s", "max_hourly_micros": 1.5}),
            serde_json::json!({"snapshot": "s", "max_hourly_micros": "100"}),
            serde_json::json!({"snapshot": "s", "max_hourly_micros": 9007199254740992u64}),
            serde_json::json!({"snapshot": "s", "max_hourly_micros": true}),
        ] {
            let envelope = create_payload(bad.clone());
            let got = w
                .ways
                .check_create(&envelope, &read(&envelope))
                .await
                .unwrap_err();
            let got = got.downcast_ref::<Refused>().expect("Refused").clone();
            assert_eq!(got, Refused::Request(PRICE_UNNAMED), "{bad}: {got:?}");
            assert!(w.broker.calls().is_empty(), "{bad}: nothing was sent");
        }
        for good in [
            serde_json::json!({"snapshot": "s", "max_hourly_micros": 1}),
            serde_json::json!({"snapshot": "s", "max_hourly_micros": 9007199254740991i64}),
        ] {
            let envelope = create_payload(good.clone());
            assert_eq!(
                w.ways
                    .check_create(&envelope, &read(&envelope))
                    .await
                    .unwrap(),
                Way::Account,
                "{good}"
            );
        }
    }

    #[tokio::test]
    async fn the_signed_highest_price_reaches_the_broker_as_signed() {
        let w = world();
        let envelope = create_payload(json!({"snapshot": "s", "max_hourly_micros": 20000}));
        w.ways
            .create(SealId::repeat_byte(2), &envelope, Some("ticket"))
            .await
            .unwrap();
        match w.broker.calls().first() {
            Some(crate::broker_mocks::BrokerCall::Create { body, .. }) => {
                assert_eq!(body["max_hourly_micros"], json!(20000));
            }
            other => panic!("no create was sent: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_create_that_names_prices_keeps_them_in_the_placement() {
        let w = world();
        *w.broker.hourly_micros.lock().unwrap() = Some(10800);
        *w.broker.stopped_hourly_micros.lock().unwrap() = Some(200);
        let envelope = create_payload(json!({"snapshot": "s", "max_hourly_micros": 20000}));
        let made = w
            .ways
            .create(SealId::repeat_byte(2), &envelope, Some("ticket"))
            .await
            .unwrap();
        let placement = w.placements.get(&made.id).await.unwrap().unwrap();
        assert_eq!(placement.hourly_micros, Some(10800));
        assert_eq!(placement.stopped_hourly_micros, Some(200));

        let w = world();
        let envelope = create_payload(json!({"snapshot": "s", "max_hourly_micros": 20000}));
        let made = w
            .ways
            .create(SealId::repeat_byte(2), &envelope, Some("ticket"))
            .await
            .unwrap();
        let placement = w.placements.get(&made.id).await.unwrap().unwrap();
        assert_eq!(placement.hourly_micros, None);
        assert_eq!(placement.stopped_hourly_micros, None);
    }

    fn world_with_hashes(map: std::collections::BTreeMap<String, String>) -> World {
        let (clock, now) = movable_clock();
        let broker = MockBroker::new();
        let providers = MockProviders::new();
        let placements = Arc::new(InMemoryPlacementRepo::default());
        World {
            ways: Arc::new(
                SandboxWays::new(
                    Arc::new(Deposit(Some(Ok(DEPOSIT)), Default::default())),
                    Some((
                        BROKER_APP.into(),
                        account_way(broker.clone(), providers.clone()),
                    )),
                    placements.clone(),
                    InMemorySpentEnvelopes::new(),
                )
                .with_image_hashes(map)
                .with_clock(now),
            ),
            broker,
            providers,
            placements,
            clock,
            deposit_looks: Default::default(),
            crypto: crate::crypto::RealCrypto::new_for_test([0; 32]),
        }
    }

    #[tokio::test]
    async fn offered_says_whether_somebody_takes_the_image_at_the_signed_price() {
        let w = world();
        *w.providers.offers.lock().unwrap() = vec![
            priced_offer("provider-app", "s", "sha256:b160", Some(15000)),
            priced_offer("other-app", "s", "sha256:b160", Some(90000)),
        ];
        let signed = read(&create_payload(json!({
            "snapshot": "s", "max_hourly_micros": 20000
        })));
        assert!(
            w.ways.offered(&signed).await.unwrap(),
            "one takes it at 15000"
        );

        let w = world();
        *w.providers.offers.lock().unwrap() = vec![
            priced_offer("provider-app", "s", "sha256:b160", Some(15000)),
            priced_offer("other-app", "s", "sha256:b160", Some(90000)),
        ];
        let signed = read(&create_payload(json!({
            "snapshot": "s", "max_hourly_micros": 10000
        })));
        assert!(!w.ways.offered(&signed).await.unwrap(), "both ask more");

        let w = world();
        *w.providers.offers.lock().unwrap() =
            vec![priced_offer("provider-app", "s", "sha256:b160", None)];
        assert!(
            w.ways.offered(&signed).await.unwrap(),
            "a price that is not known counts as yes: the broker decides"
        );

        let w = world();
        *w.providers.offers.lock().unwrap() = vec![priced_offer(
            "provider-app",
            "s",
            "sha256:b160",
            Some(15000),
        )];
        w.providers
            .down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            w.ways.offered(&signed).await.unwrap(),
            "a list that is not known counts as yes"
        );

        let w = world();
        *w.providers.offers.lock().unwrap() = vec![priced_offer(
            "provider-app",
            "s",
            "sha256:b160",
            Some(15000),
        )];
        let signed = read(&create_payload(json!({
            "snapshot": "s", "max_hourly_micros": 20000, "providers": ["another-app"]
        })));
        assert!(
            !w.ways.offered(&signed).await.unwrap(),
            "the payer named another one"
        );

        let w = world();
        *w.providers.offers.lock().unwrap() = vec![priced_offer(
            "provider-app",
            "s",
            "sha256:b160",
            Some(15000),
        )];
        let signed = read(&create_payload(json!({
            "snapshot": "s", "max_hourly_micros": 20000, "providers": ["other-app", "provider-app"]
        })));
        assert!(w.ways.offered(&signed).await.unwrap());

        let w = world_with_hashes(std::collections::BTreeMap::from([(
            "s".to_string(),
            "sha256:b160".to_string(),
        )]));
        *w.providers.offers.lock().unwrap() = vec![priced_offer(
            "provider-app",
            "renamed-snapshot",
            "sha256:b160",
            Some(15000),
        )];
        let signed = read(&create_payload(json!({
            "snapshot": "s", "max_hourly_micros": 20000
        })));
        assert!(
            w.ways.offered(&signed).await.unwrap(),
            "the image is the one a create asks for"
        );
    }


    #[tokio::test]
    async fn a_provider_that_did_not_answer_is_left_alone_by_the_passes_for_a_minute() {
        let w = world();
        w.placements.record(&placed("sb-silent", OWNER)).await.unwrap();
        w.placements.record(&placed("sb-silent-2", OWNER)).await.unwrap();
        w.broker.refuse("get", 502, "provider_unreachable", "");
        let error = w.ways.get_sandbox("sb-silent").await.unwrap_err();
        let refused = error
            .downcast_ref::<crate::broker::BrokerError>()
            .expect("BrokerError");
        assert_eq!(refused.status, 502);

        let passes = w.ways.for_passes();
        let error = passes.get_sandbox("sb-silent-2").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "the sandbox's provider did not answer a moment ago"
        );
        assert_eq!(
            w.broker.calls().iter().filter(|call| matches!(call, crate::broker_mocks::BrokerCall::Get(_))).count(),
            1,
            "the second agent of the silent app costs no look"
        );

        w.broker.accept("get");
        assert!(w.ways.get_sandbox("sb-silent").await.is_ok());
        assert!(
            passes.get_sandbox("sb-silent-2").await.is_ok(),
            "an answer opens the app again"
        );

        w.broker.refuse("get", 502, "provider_unreachable", "");
        assert!(w.ways.get_sandbox("sb-silent").await.is_err());
        assert!(passes.get_sandbox("sb-silent-2").await.is_err());
        w.clock
            .fetch_add(61, std::sync::atomic::Ordering::SeqCst);
        let error = passes.get_sandbox("sb-silent-2").await.unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::broker::BrokerError>()
                .is_some_and(|refused| refused.status == 502),
            "after the minute the pass looks again: {error:#}"
        );

        let stop_before = w
            .broker
            .calls()
            .iter()
            .filter(|call| matches!(call, crate::broker_mocks::BrokerCall::Stop(_)))
            .count();
        w.ways.stop_as_app(SealId::repeat_byte(1), "sb-silent").await.ok();
        assert_eq!(
            w.broker
                .calls()
                .iter()
                .filter(|call| matches!(call, crate::broker_mocks::BrokerCall::Stop(_)))
                .count(),
            stop_before + 1,
            "what a person asks for is always sent"
        );

        let deposit_before = w.deposit_looks.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            passes.get_sandbox("deposit-sbx").await.unwrap().is_some(),
            "a deposit sandbox is always looked at"
        );
        assert_eq!(
            w.deposit_looks.load(std::sync::atomic::Ordering::SeqCst),
            deposit_before + 1
        );
    }

    #[tokio::test]
    async fn a_call_without_an_answer_also_marks_the_provider_silent_for_the_passes() {
        let w = world();
        w.placements.record(&placed("sb-silent", OWNER)).await.unwrap();
        *w.broker.meanwhile.lock().unwrap() = Some(Box::new(|call| match call {
            crate::broker_mocks::BrokerCall::Get(_) => Err(anyhow::Error::new(
                crate::broker::NoAnswer { op: "get" },
            )),
            _ => Ok(()),
        }));
        let error = w.ways.get_sandbox("sb-silent").await.unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::broker::NoAnswer>()
                .is_some_and(|no_answer| no_answer.op == "get"),
            "{error:#}"
        );
        let passes = w.ways.for_passes();
        let error = passes.get_sandbox("sb-silent").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "the sandbox's provider did not answer a moment ago"
        );
        assert_eq!(
            w.broker
                .calls()
                .iter()
                .filter(|call| matches!(call, crate::broker_mocks::BrokerCall::Get(_)))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn a_gateway_timeout_is_remembered_and_a_real_answer_ends_the_memory() {
        let w = world();
        w.placements.record(&placed("sb-silent", OWNER)).await.unwrap();
        w.broker.refuse("get", 504, "", "");
        assert!(w.ways.get_sandbox("sb-silent").await.is_err());
        let passes = w.ways.for_passes();
        assert!(
            passes.get_sandbox("sb-silent").await.is_err(),
            "a 504 is remembered like a provider that cannot be reached"
        );

        w.broker.accept("get");
        assert!(w.ways.get_sandbox("sb-silent").await.is_ok());
        w.broker.refuse("get", 404, "not_found", "");
        assert!(w.ways.get_sandbox("sb-silent").await.is_err());
        let passes = w.ways.for_passes();
        assert!(
            passes
                .get_sandbox("sb-silent")
                .await
                .is_err_and(|error| !error.to_string().contains("moment ago")),
            "an answer, whatever it says, ends the memory: looked at again"
        );
    }

    #[tokio::test]
    async fn a_create_goes_to_the_broker_exactly_when_it_names_it() {
        let w = world();
        let way = |provider: serde_json::Value| {
            let signed = read(&request(
                &OWNER,
                "create",
                "",
                json!({"provider": provider}),
            ));
            let ways = &w.ways;
            async move { ways.way_of_create(&signed).await.unwrap() }
        };
        assert_eq!(
            way(json!(format!("{BROKER_SIGNER:#x}"))).await,
            Way::Account
        );
        assert_eq!(way(json!(format!("{BROKER_SIGNER}"))).await, Way::Account);
        assert_eq!(way(json!(format!("{DEPOSIT:#x}"))).await, Way::Deposit);
        let third = Address::repeat_byte(3);
        assert_eq!(way(json!(format!("{third:#x}"))).await, Way::Deposit);
        assert_eq!(way(json!(null)).await, Way::Deposit);
        assert_eq!(way(json!("no address")).await, Way::Deposit);
    }

    #[tokio::test]
    async fn a_seller_that_is_down_does_not_hold_up_the_customers_of_the_other() {
        let to = |seller: Address| {
            read(&request(
                &OWNER,
                "create",
                "",
                json!({"provider": format!("{seller:#x}")}),
            ))
        };
        for deposit in [None, Some(Err("down".to_string()))] {
            let w = world_with(deposit);
            let way = w.ways.way_of_create(&to(BROKER_SIGNER)).await.unwrap();
            assert_eq!(way, Way::Account);
            let way = w.ways.way_of_create(&to(DEPOSIT)).await.unwrap();
            assert_eq!(way, Way::Deposit);
        }

        let w = world();
        w.broker.down.store(true, Ordering::SeqCst);
        let way = w.ways.way_of_create(&to(DEPOSIT)).await.unwrap();
        assert_eq!(way, Way::Deposit);
        let unsaid = w.ways.way_of_create(&to(BROKER_SIGNER)).await;
        assert_eq!(refusal(unsaid).code(), "sandbox_broker_unavailable");
    }

    #[tokio::test]
    async fn without_a_broker_every_create_is_the_deposit_providers() {
        let ways = SandboxWays::deposit_only(Arc::new(Deposit(None, Default::default())));
        let signed = read(&request(&OWNER, "create", "", json!({})));
        assert_eq!(ways.way_of_create(&signed).await.unwrap(), Way::Deposit);
    }

    #[tokio::test]
    async fn a_route_refuses_a_create_that_the_worker_would_refuse() {
        let w = world();
        let good = request(&OWNER, "create", "", json!({}));
        let way = w.ways.check_create(&good, &read(&good)).await.unwrap();
        assert_eq!(way, Way::Account);
        w.ways
            .admit(&good, Signed::Create, &w.crypto)
            .await
            .unwrap();
        let again = w.ways.check_create(&good, &read(&good)).await;
        assert_eq!(refusal(again), ALREADY_USED);

        let old = request(&OWNER, "create", "", json!({"expires_at": 1}));
        assert!(refusal(w.ways.check_create(&old, &read(&old)).await)
            .to_string()
            .contains("expired"));
        let deposit = request(
            &OWNER,
            "create",
            "",
            json!({"provider": format!("{DEPOSIT:#x}"), "expires_at": 1}),
        );
        let way = w.ways.check_create(&deposit, &read(&deposit)).await;
        assert_eq!(way.unwrap(), Way::Deposit, "that provider judges it");
    }

    #[tokio::test]
    async fn a_start_or_stop_goes_where_the_sandbox_was_bought() {
        let w = world();
        w.placements.record(&placed("sb-a", OWNER)).await.unwrap();
        let ask = |id: &'static str, envelope: SandboxEnvelope, start: bool| {
            let ways = &w.ways;
            async move {
                ways.check_start_stop(id, &envelope, &read(&envelope), start)
                    .await
            }
        };
        let to_deposit = json!({"provider": format!("{DEPOSIT:#x}")});

        let got = ask("sb-a", request(&OWNER, "start", "sb-a", json!({})), true).await;
        assert_eq!(got.unwrap().unwrap().sandbox_id, "sb-a");
        let got = ask(
            "sb-d",
            request(&OWNER, "start", "sb-d", to_deposit.clone()),
            true,
        )
        .await;
        assert_eq!(got.unwrap(), None);
        let got = ask(
            "sb-d",
            request(&OWNER, "stop", "sb-d", json!({"provider": null})),
            false,
        );
        assert_eq!(got.await.unwrap(), None);

        for (id, changes) in [("sb-a", to_deposit), ("sb-a", json!({"provider": null}))] {
            let got = ask(id, request(&OWNER, "stop", id, changes), false).await;
            assert_eq!(refusal(got), Refused::WrongSeller);
        }
        let got = ask("sb-d", request(&OWNER, "start", "sb-d", json!({})), true).await;
        assert_eq!(refusal(got), Refused::WrongSeller);
    }

    #[tokio::test]
    async fn only_the_payer_starts_and_anybody_the_attestor_lets_stops() {
        let w = world();
        let placement = placed("sb-a", OWNER);
        w.placements.record(&placement).await.unwrap();
        let start = request(&OTHER, "start", "sb-a", json!({}));
        let stop = request(&OTHER, "stop", "sb-a", json!({"nonce": "n-2"}));

        let got = w
            .ways
            .check_start_stop("sb-a", &start, &read(&start), true)
            .await;
        assert_eq!(refusal(got), Refused::NotThePayer(placement.payer));
        let got = w
            .ways
            .check_start_stop("sb-a", &stop, &read(&stop), false)
            .await;
        assert!(got.unwrap().is_some());

        let refused = w
            .ways
            .admit(&start, Signed::Start(&placement), &w.crypto)
            .await
            .unwrap_err();
        let refused = refused.downcast_ref::<SandboxError>().unwrap();
        assert_eq!((refused.op.as_str(), refused.status), ("start", None));
        assert!(refused.message.contains("only the wallet that pays"));
        w.ways
            .admit(&stop, Signed::Stop(&placement), &w.crypto)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn while_nobody_can_verify_the_broker_a_stop_goes_on_and_a_start_waits() {
        let w = world();
        let placement = placed("sb-a", OWNER);
        w.placements.record(&placement).await.unwrap();
        w.broker.unverified.store(true, Ordering::SeqCst);
        assert_eq!(w.ways.signer_shown().await, Some(BROKER_SIGNER));

        let stop = request(&OWNER, "stop", "sb-a", json!({}));
        let got = w
            .ways
            .check_start_stop("sb-a", &stop, &read(&stop), false)
            .await;
        assert_eq!(got.unwrap().unwrap().sandbox_id, "sb-a");
        w.ways
            .admit(&stop, Signed::Stop(&placement), &w.crypto)
            .await
            .unwrap();
        let to_deposit = json!({"provider": format!("{DEPOSIT:#x}")});
        let stop = request(&OWNER, "stop", "sb-a", to_deposit);
        let got = w
            .ways
            .check_start_stop("sb-a", &stop, &read(&stop), false)
            .await;
        assert_eq!(refusal(got), Refused::WrongSeller);

        let waits = Refused::Unavailable(BROKER_UNAVAILABLE.into());
        let start = request(&OWNER, "start", "sb-a", json!({"nonce": "n-2"}));
        let got = w
            .ways
            .check_start_stop("sb-a", &start, &read(&start), true)
            .await;
        assert_eq!(refusal(got), waits);
        let create = request(&OWNER, "create", "", json!({"nonce": "n-3"}));
        for (envelope, call) in [
            (&start, Signed::Start(&placement)),
            (&create, Signed::Create),
        ] {
            let admitted = w.ways.admit(envelope, call, &w.crypto).await;
            assert_eq!(refusal(admitted), waits, "{call:?}");
        }
    }

    #[tokio::test]
    async fn a_sandbox_of_another_broker_is_asked_of_nobody() {
        let w = world();
        let mut placement = placed("sb-a", OWNER);
        placement.broker_app_id = "last-years-broker".into();
        w.placements.record(&placement).await.unwrap();
        let stop = request(&OWNER, "stop", "sb-a", json!({}));

        let got = w
            .ways
            .check_start_stop("sb-a", &stop, &read(&stop), false)
            .await;
        assert_eq!(refusal(got).code(), "sandbox_broker_unavailable");
        let error = w
            .ways
            .admit(&stop, Signed::Stop(&placement), &w.crypto)
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<SandboxError>().is_none(), "{error}");
        assert!(error.to_string().contains("last-years-broker"), "{error}");
        assert_eq!(w.broker.calls(), vec![]);
    }

    #[tokio::test]
    async fn what_the_provider_would_check_is_checked_before_the_broker_is_asked() {
        let w = world();
        let placement = placed("sb-a", OWNER);
        let now = chrono::Utc::now().timestamp();
        let long = "n".repeat(129);
        let cases = [
            ("create", "", json!({"expires_at": now}), "expired"),
            ("create", "", json!({"expires_at": now + 330}), "5 minutes"),
            (
                "create",
                "",
                json!({"type": "sandbox-grant"}),
                "not a request",
            ),
            (
                "create",
                "",
                json!({"type": null, "action": "start"}),
                "something else",
            ),
            ("create", "sb-a", json!({}), "names no sandbox"),
            ("create", "", json!({"nonce": ""}), "nonce"),
            ("create", "", json!({"nonce": long}), "nonce"),
            (
                "create",
                "",
                json!({"provider": format!("{DEPOSIT:#x}")}),
                "another way",
            ),
            ("create", "", json!({"provider": null}), "another way"),
            (
                "start",
                "sb-b",
                json!({}),
                "not this agent's current sandbox",
            ),
            ("start", "", json!({}), "not this agent's current sandbox"),
            ("start", "sb-a", json!({"action": "stop"}), "something else"),
            (
                "stop",
                "sb-a",
                json!({"action": "delete"}),
                "something else",
            ),
        ];
        for (action, id, changes, says) in cases {
            let call = match action {
                "create" => Signed::Create,
                "start" => Signed::Start(&placement),
                _ => Signed::Stop(&placement),
            };
            let envelope = request(&OWNER, action, id, changes.clone());
            let error = w.ways.admit(&envelope, call, &w.crypto).await.unwrap_err();
            let refused = error
                .downcast_ref::<SandboxError>()
                .unwrap_or_else(|| panic!("{action} {changes}: {error}"));
            assert_eq!(refused.status, None, "{action} {changes}");
            assert!(
                refused.message.contains(says),
                "{action} {changes}: {refused}"
            );
            assert!(!refused.is_transient(), "{action} {changes}");
        }

        let mut forged = request(&OWNER, "create", "", json!({}));
        forged.wallet_address = Address::repeat_byte(9);
        let error = w.ways.admit(&forged, Signed::Create, &w.crypto).await;
        let error = error.unwrap_err();
        assert!(error.downcast_ref::<SandboxError>().is_some(), "{error}");

        let good = request(&OWNER, "create", "", json!({}));
        let signed = w.ways.admit(&good, Signed::Create, &w.crypto).await;
        assert_eq!(
            signed.unwrap().payload,
            json!({"snapshot": "s", "max_hourly_micros": 20000})
        );
    }

    #[tokio::test]
    async fn one_envelope_buys_one_call() {
        let w = world();
        let envelope = request(&OWNER, "create", "", json!({}));
        let (one, two) = tokio::join!(
            w.ways.admit(&envelope, Signed::Create, &w.crypto),
            w.ways.admit(&envelope, Signed::Create, &w.crypto),
        );
        assert_eq!([&one, &two].iter().filter(|r| r.is_ok()).count(), 1);
        let refused = one.err().or(two.err()).unwrap();
        assert!(refused.to_string().contains("used already"), "{refused}");

        let other = request(&OTHER, "create", "", json!({}));
        w.ways
            .admit(&other, Signed::Create, &w.crypto)
            .await
            .expect("another wallet may use the same nonce");
    }

    fn named(seller: Address) -> CanonicalSignedMessage {
        read(&request(
            &OWNER,
            "create",
            "",
            json!({"provider": format!("{seller:#x}")}),
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_longer_than_ten_seconds_for_a_silent_broker() {
        use futures::FutureExt as _;
        let w = world_with(None);
        w.broker.silent.store(true, Ordering::SeqCst);
        let sandbox = placed("sb-1", OWNER);
        w.placements.record(&sandbox).await.unwrap();
        let create = request(&OWNER, "create", "", json!({}));
        let start = request(&OWNER, "start", "sb-1", json!({}));
        let hour = Duration::from_secs(3600);
        for (name, wait) in [
            (
                "a create",
                async { refusal(w.ways.check_create(&create, &read(&create)).await).to_string() }
                    .boxed_local(),
            ),
            (
                "a start",
                async {
                    let signed = read(&start);
                    let checked = w.ways.check_start_stop("sb-1", &start, &signed, true);
                    refusal(checked.await).to_string()
                }
                .boxed_local(),
            ),
            (
                "the worker's create",
                async {
                    let admitted = w.ways.admit(&create, Signed::Create, &w.crypto);
                    admitted.await.unwrap_err().to_string()
                }
                .boxed_local(),
            ),
            (
                "the worker's start",
                async {
                    let admitted = w.ways.admit(&start, Signed::Start(&sandbox), &w.crypto);
                    admitted.await.unwrap_err().to_string()
                }
                .boxed_local(),
            ),
        ] {
            let asked = Instant::now();
            let said = tokio::time::timeout(hour, wait)
                .await
                .unwrap_or_else(|_| panic!("{name} waits for ever"));
            assert!(said.contains("not available"), "{name}: {said}");
            assert_eq!(asked.elapsed().as_secs(), 10, "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_names_the_known_deposit_provider_waits_for_nobody() {
        let moved = Address::repeat_byte(0xd1);
        let mut w = world_with(Some(Ok(moved)));
        w.ways = Arc::new((*w.ways).clone().with_deposit_provider(DEPOSIT));
        let asked = Instant::now();
        w.broker.silent.store(true, Ordering::SeqCst);
        let way = |seller| {
            let ways = &w.ways;
            async move { ways.way_of_create(&named(seller)).await.unwrap() }
        };
        assert_eq!(way(DEPOSIT).await, Way::Deposit);
        assert_eq!(way(moved).await, Way::Deposit, "its own discovery says so");
        assert_eq!(asked.elapsed().as_millis(), 0);
        assert!(w.ways.is_deposit_provider(moved), "and is remembered");
        assert!(!w.ways.is_deposit_provider(DEPOSIT));
    }

    #[tokio::test]
    async fn a_deposit_provider_whose_identity_is_read_is_known_from_then_on() {
        let w = world();
        assert!(!w.ways.is_deposit_provider(DEPOSIT));
        w.ways.service_identity().await.unwrap();
        assert!(w.ways.is_deposit_provider(DEPOSIT));
    }

    #[tokio::test]
    async fn a_broker_without_a_signer_is_shown_as_none() {
        let w = world();
        *w.broker.signer.lock().unwrap() = Address::ZERO;
        assert_eq!(w.ways.signer_shown().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn the_signer_a_page_shows_is_asked_for_once_a_minute() {
        let moved = Address::repeat_byte(0xb1);
        let w = world();
        let after = |secs| tokio::time::sleep(Duration::from_secs(secs));
        assert_eq!(w.ways.signer_shown().await, Some(BROKER_SIGNER));
        *w.broker.signer.lock().unwrap() = moved;
        after(59).await;
        assert_eq!(w.ways.signer_shown().await, Some(BROKER_SIGNER));
        after(1).await;
        assert_eq!(w.ways.signer_shown().await, Some(moved));
        w.broker.down.store(true, Ordering::SeqCst);
        after(60).await;
        assert_eq!(w.ways.signer_shown().await, None);
        w.broker.down.store(false, Ordering::SeqCst);
        after(4).await;
        assert_eq!(w.ways.signer_shown().await, None);
        after(1).await;
        assert_eq!(w.ways.signer_shown().await, Some(moved));
    }

    #[tokio::test(start_paused = true)]
    async fn no_page_waits_longer_than_two_seconds_for_the_signer() {
        let w = world();
        w.broker.silent.store(true, Ordering::SeqCst);
        let asked = Instant::now();
        let pages = (0..20).map(|_| w.ways.signer_shown());
        assert_eq!(futures::future::join_all(pages).await, [None; 20]);
        assert_eq!(asked.elapsed().as_secs(), 2);
    }

    #[test]
    fn named_providers_are_one_condition_or_two() {
        for (payload, named) in [
            (json!({}), None),
            (json!({"providers": null, "provider_app_id": null}), None),
            (json!({"providers": ["a", "b"]}), Some(vec!["a", "b"])),
            (json!({"provider_app_id": "a"}), Some(vec!["a"])),
            (
                json!({"providers": ["a", "b"], "provider_app_id": "b"}),
                Some(vec!["b"]),
            ),
            (
                json!({"providers": ["a"], "provider_app_id": "b"}),
                Some(vec![]),
            ),
        ] {
            let named = named.map(|apps| apps.into_iter().map(String::from).collect());
            assert_eq!(named_providers(&payload), Ok(named), "{payload}");
        }
        for payload in [
            json!({"providers": "a"}),
            json!({"providers": []}),
            json!({"providers": ["a", 1]}),
            json!({"providers": {"a": true}}),
            json!({"provider_app_id": 1}),
            json!({"provider_app_id": ""}),
            json!({"provider_app_id": ["a"]}),
        ] {
            let refused = named_providers(&payload);
            assert!(matches!(refused, Err(Refused::Request(_))), "{payload}");
        }
    }

    #[tokio::test]
    async fn a_create_with_garbled_providers_is_refused_by_the_route() {
        let w = world();
        let envelope = request(&OWNER, "create", "", json!({"payload": {"providers": "a"}}));
        assert_eq!(
            refusal(w.ways.check_create(&envelope, &read(&envelope)).await),
            Refused::Request("providers has to be a list of app ids")
        );
    }

    #[test]
    fn a_public_address_is_a_scheme_a_host_and_perhaps_a_port() {
        for good in [
            "https://8080-sb-1.provider.test",
            "http://8080-sb-1.35.253.41.164.nip.io:4000",
            "http://localhost:4000",
        ] {
            assert!(is_public_address(good), "{good}");
        }
        for bad in [
            "",
            "8080-sb-1.provider.test",
            "ftp://provider.test",
            "javascript://provider.test",
            "javascript:alert",
            "https://",
            "https://:443",
            "https://provider.test:",
            "https://provider.test:0",
            "https://provider.test:65536",
            "https://provider.test:443:1",
            "https://provider.test:+1",
            "https://provider.test/path",
            "https://provider.test?x=1",
            "https://provider.test#x",
            "https://user@provider.test",
            "https://provider.test\\",
            "https://provider.test'",
            "https://provider.test\"onclick=",
            "https://provider test",
            "https://provider.test\n",
            "https://-provider.test",
            "https://[::1]:80",
            "https://prov\u{456}der.test",
        ] {
            assert!(!is_public_address(bad), "{bad}");
        }
        let named = BTreeMap::from([
            (8080, "https://8080-sb-1.provider.test/".to_string()),
            (3000, "javascript:alert(1)".to_string()),
        ]);
        assert_eq!(
            public_addresses(named),
            BTreeMap::from([(8080, "https://8080-sb-1.provider.test".to_string())])
        );
    }

    #[tokio::test]
    async fn a_start_under_a_delegation_is_the_payers_own() {
        let w = world();
        let placement = placed("sb-a", OWNER);
        w.placements.record(&placement).await.unwrap();
        let start = request(&OTHER, "start", "sb-a", json!({}));
        let signed = read(&start);
        let by = |wallet| {
            w.ways
                .check_start_stop_for(wallet, "sb-a", &start, &signed, true)
        };
        assert_eq!(by(placement.payer).await.unwrap(), Some(placement.clone()));
        assert_eq!(
            refusal(by(start.wallet_address).await),
            Refused::NotThePayer(placement.payer)
        );
    }

    #[tokio::test]
    async fn an_envelope_is_not_spent_while_the_broker_is_away() {
        let w = world();
        let envelope = request(&OWNER, "create", "", json!({}));
        w.broker.down.store(true, Ordering::SeqCst);
        let error = w.ways.admit(&envelope, Signed::Create, &w.crypto).await;
        let error = error.unwrap_err();
        assert!(error.downcast_ref::<SandboxError>().is_none(), "{error}");
        assert!(error.to_string().contains("not available"), "{error}");
        w.broker.down.store(false, Ordering::SeqCst);
        w.ways
            .admit(&envelope, Signed::Create, &w.crypto)
            .await
            .expect("the same envelope once the broker is back");
    }
}

/// The one way api and worker build the sandbox router: the deposit client
/// each of them already has, and — when a broker is configured and its
/// client could be built — the account way over it, with the crypto, the
/// notes, the provision check and the create body every call of the router
/// needs. From here on the broker's providers are kept checked. Without a
/// broker the router is the deposit client's own ways, and everything of it
/// works as today.
pub fn build_router(
    cfg: &crate::Config,
    deposit: Arc<dyn SandboxClient>,
    crypto: Arc<dyn CryptoModule>,
    attestor: Option<Arc<crate::identity::AttestorDiscovery>>,
    broker: Option<AccountWay>,
    placements: Arc<dyn PlacementRepo>,
    spent: Arc<dyn SpentEnvelopes>,
    notes: Arc<dyn crate::placements::CreateNotes>,
) -> Arc<SandboxWays> {
    let account = broker
        .zip(cfg.sandbox_broker.as_ref())
        .map(|(way, cfg)| (cfg.app_id.clone(), way));
    if let Some((_, way)) = &account {
        tokio::spawn(crate::broker::keep_checked(way.providers.clone()));
    }
    let mut ways = SandboxWays::new(deposit, account, placements, spent)
        .with_crypto(crypto)
        .with_notes(notes)
        .with_create_body(
            cfg.sandbox_public_ports.clone(),
            cfg.attestor_public_url.clone(),
            container_env(cfg),
        )
        .with_image_hashes(
            cfg.sandbox_broker
                .as_ref()
                .map(|it| it.image_hashes.clone())
                .unwrap_or_default(),
        );
    if let Some(provider) = cfg.sandbox_provider_addr {
        ways = ways.with_deposit_provider(provider);
    }
    if ways.account.is_some() {
        if let Some(attestor) = attestor {
            ways = ways.with_provision_guard(StillTrustedByChain::new(attestor));
        }
    }
    Arc::new(ways)
}

/// The chain, storage and contract config every container this attestor
/// creates carries, from the attestor's settings and not the owner's
/// payload.
pub fn container_env(cfg: &crate::Config) -> Vec<(String, String)> {
    vec![
        ("CHAIN_RPC_URL".into(), cfg.chain_rpc.clone()),
        ("INDEXER_URL".into(), cfg.storage_indexer.clone()),
        (
            "AGENTIC_ID_ADDR".into(),
            format!("{:#x}", cfg.agentic_id_addr),
        ),
        (
            "VERIFIED_FEEDBACK_ADDR".into(),
            cfg.verified_feedback_addr
                .map(|a| format!("{a:#x}"))
                .unwrap_or_default(),
        ),
    ]
}

#[async_trait]
impl SandboxClient for SandboxWays {
    async fn attestor_tls_statement(
        &self,
        provider: Address,
    ) -> Result<alloy::primitives::Bytes, RelayError> {
        let directory = match &self.account {
            Some(account) if !self.is_deposit_provider(provider) => &account.way.providers,
            _ => return self.deposit.attestor_tls_statement(provider).await,
        };
        let theirs = directory.attestor_tls_statement(provider).await;
        if theirs.is_ok() {
            return theirs;
        }
        // It may be the deposit provider's, which nobody has asked yet or
        // which has moved; not even a directory that is down is in its way.
        match self.deposit.attestor_tls_statement(provider).await {
            Err(RelayError::UnknownProvider) => theirs,
            deposits => deposits,
        }
    }

    async fn authenticated_service_identity(
        &self,
        sandbox_id: &str,
    ) -> anyhow::Result<Option<SandboxServiceIdentity>> {
        if let Some(placement) = self.placements.get(sandbox_id).await? {
            let account = self.account_of(&placement)?;
            return Ok(Some(
                account.providers.issuer(&placement.provider_app_id).await?,
            ));
        }
        self.deposit
            .authenticated_service_identity(sandbox_id)
            .await
    }

    async fn service_identity(&self) -> anyhow::Result<Option<(Address, String)>> {
        let identity = self.deposit.service_identity().await?;
        if let Some((provider, _)) = &identity {
            self.remember_deposit_provider(*provider);
        }
        Ok(identity)
    }

    async fn create(
        &self,
        seal_id: SealId,
        envelope: &SandboxEnvelope,
        boot_ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse> {
        let signed = read_signed(envelope).map_err(never_left)?;
        if self.way_of_create(&signed).await.map_err(never_left)? == Way::Deposit {
            return self.deposit.create(seal_id, envelope, boot_ticket).await;
        }
        let (account, body, note) = self
            .ready_to_send(seal_id, envelope, &signed, boot_ticket)
            .await
            .map_err(never_left)?;
        let placed = match account
            .way
            .broker
            .create(seal_id, envelope.wallet_address, &body)
            .await
        {
            Ok(placed) => placed,
            Err(error) => {
                if let (Some(notes), Some(note)) = (&self.notes, note) {
                    let refused = error
                        .downcast_ref::<crate::broker::BrokerError>()
                        .map_or(false, |refused| refused.status < 500);
                    if refused {
                        if let Err(settle) = notes.settle(std::slice::from_ref(&note)).await {
                            tracing::warn!(error = %settle, "a refused create's note could not be settled");
                        }
                    }
                }
                return Err(error);
            }
        };
        let placement = Placement {
            sandbox_id: placed.sandbox.id.clone(),
            broker_app_id: account.app_id.clone(),
            seal_id,
            payer: envelope.wallet_address,
            provider_app_id: placed.provider_app_id.clone(),
            preview_urls: public_addresses(placed.preview_urls),
            hourly_micros: placed.hourly_micros,
            stopped_hourly_micros: placed.stopped_hourly_micros,
        };
        if let Err(error) = self.placements.record(&placement).await {
            if let Err(delete) = account.way.broker.delete(&placed.sandbox.id).await {
                tracing::error!(
                    %error, %delete, sandbox_id = %placed.sandbox.id,
                    "a placement write failed and its sandbox could not be deleted at the broker"
                );
            }
            return Err(error);
        }
        Ok(placed.sandbox)
    }

    async fn start(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        let signed = read_signed(envelope)?;
        if let Some(placement) = self
            .check_start_stop(&signed.resource_id, envelope, &signed, true)
            .await
            .map_err(|error| not_sent("start", error))?
        {
            same_agent(&placement, seal_id)?;
            let account = self.account_of(&placement)?;
            self.admit(envelope, Signed::Start(&placement), self.crypto()?)
                .await?;
            account.broker.start(&placement.sandbox_id).await
        } else {
            self.deposit.start(seal_id, envelope).await
        }
    }

    async fn stop(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        let signed = read_signed(envelope)?;
        if let Some(placement) = self
            .check_start_stop(&signed.resource_id, envelope, &signed, false)
            .await
            .map_err(|error| not_sent("stop", error))?
        {
            same_agent(&placement, seal_id)?;
            let account = self.account_of(&placement)?;
            self.admit(envelope, Signed::Stop(&placement), self.crypto()?)
                .await?;
            account.broker.stop(&placement.sandbox_id).await
        } else {
            self.deposit.stop(seal_id, envelope).await
        }
    }

    async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
        if let Some(placement) = self.placements.get(sandbox_id).await? {
            let account = self.account_of(&placement)?;
            return account.broker.delete(&placement.sandbox_id).await;
        }
        self.deposit.admin_delete(sandbox_id).await
    }

    async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        if let Some(placement) = self.placements.get(sandbox_id).await? {
            let account = self.account_of(&placement)?;
            let answer = account.broker.get(&placement.sandbox_id).await;
            self.note_provider_answer(&placement.provider_app_id, &answer);
            return answer;
        }
        self.deposit.get_sandbox(sandbox_id).await
    }

    async fn grant_lookup(
        &self,
        owner: Address,
        grantee: Address,
    ) -> anyhow::Result<Option<SandboxGrant>> {
        self.deposit.grant_lookup(owner, grantee).await
    }

    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        let signed = read_signed(envelope)?;
        if self.way_of_create(&signed).await? == Way::Account {
            if let Some(account) = &self.account {
                return account.way.broker.relay_grant(envelope, body, revoke).await;
            }
        }
        self.deposit.relay_grant(envelope, body, revoke).await
    }

    async fn start_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.as_app(seal_id, sandbox_id, "start").await
    }

    async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.as_app(seal_id, sandbox_id, "stop").await
    }
}

impl SandboxWays {
    /// What comes before a create leaves for the broker. The request is spent
    /// and the create noted when this returns, so the call has to follow.
    async fn ready_to_send(
        &self,
        seal_id: SealId,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
        boot_ticket: Option<&str>,
    ) -> anyhow::Result<(&Account, serde_json::Value, Option<i64>)> {
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this attestor has no sandbox broker"))?;
        let named = named_providers(&signed.payload)
            .map_err(|refused| not_sent("create", refused.into()))?;
        let ready = account.way.providers.ready().await?;
        let providers: Vec<String> = match named {
            Some(named) => ready
                .into_iter()
                .filter(|app| named.contains(app))
                .collect(),
            None => ready,
        };
        if providers.is_empty() {
            return Err(crate::broker::BrokerError {
                op: "create",
                status: 409,
                code: "no_provider".into(),
                detail: String::new(),
                excluded_max_hourly: 0,
            }
            .into());
        }
        if let Some(guard) = &self.guard {
            guard.still_trusted().await?;
        }
        let mut obj = crate::sandbox::shared_create_body(
            &serde_json::Value::Object(self.asked_for(&signed.payload)),
            seal_id,
            &self.public_ports,
            &self.attestor_public_url,
            &self.extra_env,
            boot_ticket,
        )?;
        obj.insert("sealed".into(), serde_json::Value::Bool(true));
        obj.insert("sealed_only".into(), serde_json::Value::Bool(true));
        obj.insert(
            "providers".into(),
            serde_json::Value::Array(
                providers
                    .into_iter()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        let body = serde_json::Value::Object(obj);
        self.admit(envelope, Signed::Create, self.crypto()?).await?;
        let note = match &self.notes {
            Some(notes) => Some(
                notes
                    .note(&account.app_id, seal_id, envelope.wallet_address)
                    .await?,
            ),
            None => None,
        };
        Ok((account, body, note))
    }

    fn crypto(&self) -> anyhow::Result<&dyn CryptoModule> {
        self.crypto
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("the sandbox router has no crypto module"))
    }

    /// The stop of a row whose envelope names another sandbox than the one
    /// the row names. Everything of a stop is checked and the envelope spent,
    /// only the named sandbox and the named seller are not compared, and then
    /// this attestor stops the row's sandbox by its own call.
    pub async fn stop_the_row_sandbox(
        self: &Arc<Self>,
        seal_id: SealId,
        sandbox_id: &str,
        envelope: &SandboxEnvelope,
    ) -> anyhow::Result<()> {
        let Some(placement) = self.placements.get(sandbox_id).await? else {
            return Err(not_sent(
                "stop",
                Refused::Request(crate::sandbox::NOT_CURRENT_SANDBOX).into(),
            ));
        };
        same_agent(&placement, seal_id)?;
        let account = self.account_of(&placement)?;
        let signed = verify_envelope(envelope, self.crypto()?).map_err(|error| SandboxError {
            op: "stop".into(),
            status: None,
            message: error.to_string(),
        })?;
        check_request_envelope(envelope, &signed, "stop")
            .map_err(|refused| not_sent("stop", refused.into()))?;
        account.broker.stop(&placement.sandbox_id).await
    }

    async fn as_app(&self, seal_id: SealId, sandbox_id: &str, verb: &str) -> anyhow::Result<()> {
        let Some(placement) = self.placements.get(sandbox_id).await? else {
            return match verb {
                "start" => self.deposit.start_as_app(seal_id, sandbox_id).await,
                _ => self.deposit.stop_as_app(seal_id, sandbox_id).await,
            };
        };
        same_agent(&placement, seal_id)?;
        let account = self.account_of(&placement)?;
        let call = match verb {
            "start" => account.broker.start(&placement.sandbox_id),
            _ => account.broker.stop(&placement.sandbox_id),
        };
        match call.await {
            Ok(()) => Ok(()),
            Err(error) => {
                if let Some(refused) = error.downcast_ref::<crate::broker::BrokerError>() {
                    if refused.code == "no_grant" {
                        return Err(SandboxError {
                            op: format!("sandbox {verb} as app"),
                            status: Some(403),
                            message: refused.sentence(),
                        }
                        .into());
                    }
                }
                Err(error)
            }
        }
    }
}

/// What a provider named as public addresses, without those that are none:
/// they end up in links that owners and visitors follow, and in the card on
/// chain. An address is a scheme and a host, perhaps a port, and nothing else.
fn public_addresses(named: BTreeMap<u16, String>) -> BTreeMap<u16, String> {
    named
        .into_iter()
        .filter_map(|(port, address)| {
            let address = address.strip_suffix('/').unwrap_or(&address);
            if is_public_address(address) {
                return Some((port, address.to_string()));
            }
            tracing::warn!(port, "a provider named a public address that is none");
            None
        })
        .collect()
}

fn is_public_address(address: &str) -> bool {
    let Some(host) = ["https://", "http://"]
        .iter()
        .find_map(|scheme| address.strip_prefix(scheme))
    else {
        return false;
    };
    let (host, port) = match host.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (host, None),
    };
    host.starts_with(|c: char| c.is_ascii_alphanumeric())
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && port.is_none_or(|port| {
            port.bytes().all(|digit| digit.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port > 0)
        })
}

/// The providers the payer named, None when any will do. The broker takes the
/// one and the list as two conditions, and so does this.
/// What a create of the account way tells its payer to sign again.
pub const PRICE_UNNAMED: &str =
    "the signed request names no highest price per hour (max_hourly_micros); look at the price and sign again";

/// The highest price a payer signed, in millionths of a US dollar per hour.
/// Missing or anything but a whole number from 1 to 2^53-1 is a mistake of
/// the request; this attestor sets none of its own.
fn max_hourly_of(payload: &serde_json::Value) -> Result<i64, Refused> {
    let Some(max) = payload.get("max_hourly_micros") else {
        return Err(Refused::Request(PRICE_UNNAMED));
    };
    let max = max
        .as_i64()
        .filter(|max| (1..=9_007_199_254_740_991).contains(max))
        .ok_or(Refused::Request(PRICE_UNNAMED))?;
    Ok(max)
}

fn named_providers(payload: &serde_json::Value) -> Result<Option<Vec<String>>, Refused> {
    let given = |name: &str| payload.get(name).filter(|value| !value.is_null());
    let list = given("providers")
        .map(|apps| {
            serde_json::from_value::<Vec<String>>(apps.clone())
                .ok()
                .filter(|apps| !apps.is_empty())
                .ok_or(Refused::Request("providers has to be a list of app ids"))
        })
        .transpose()?;
    let one = given("provider_app_id")
        .map(|app| {
            app.as_str()
                .filter(|app| !app.is_empty())
                .ok_or(Refused::Request("provider_app_id has to be an app id"))
        })
        .transpose()?;
    Ok(match (list, one) {
        (list, None) => list,
        (None, Some(one)) => Some(vec![one.into()]),
        (Some(list), Some(one)) => Some(list.into_iter().filter(|app| app == one).collect()),
    })
}

fn same_agent(placement: &Placement, seal_id: SealId) -> anyhow::Result<()> {
    anyhow::ensure!(
        placement.seal_id == seal_id,
        "sandbox {} was bought for another agent",
        placement.sandbox_id
    );
    Ok(())
}

fn read_signed(envelope: &SandboxEnvelope) -> anyhow::Result<CanonicalSignedMessage> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.signed_message_b64.as_bytes())
        .map_err(|e| anyhow::anyhow!("envelope: base64 decode failed: {e}"))?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// The client of the worker's passes: [`SandboxWays`] in every call, except
/// that a sandbox of a provider app that did not answer a moment ago is not
/// looked at again until the minute is over. Everything a person asks for is
/// always sent.
struct ForPasses {
    ways: Arc<SandboxWays>,
}

#[async_trait]
impl SandboxClient for ForPasses {
    async fn attestor_tls_statement(
        &self,
        provider: Address,
    ) -> Result<alloy::primitives::Bytes, RelayError> {
        self.ways.attestor_tls_statement(provider).await
    }

    async fn service_identity(&self) -> anyhow::Result<Option<(Address, String)>> {
        self.ways.service_identity().await
    }

    async fn authenticated_service_identity(
        &self,
        sandbox_id: &str,
    ) -> anyhow::Result<Option<SandboxServiceIdentity>> {
        self.ways
            .authenticated_service_identity(sandbox_id)
            .await
    }

    async fn create(
        &self,
        seal_id: SealId,
        envelope: &SandboxEnvelope,
        boot_ticket: Option<&str>,
    ) -> anyhow::Result<SandboxCreateResponse> {
        self.ways.create(seal_id, envelope, boot_ticket).await
    }

    async fn start(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.ways.start(seal_id, envelope).await
    }

    async fn stop(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
        self.ways.stop(seal_id, envelope).await
    }

    async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
        self.ways.admin_delete(sandbox_id).await
    }

    async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        if let Some(placement) = self.ways.placements.get(sandbox_id).await? {
            if self.ways.silence_of(&placement.provider_app_id).is_some() {
                anyhow::bail!(PROVIDER_SILENT);
            }
        }
        self.ways.get_sandbox(sandbox_id).await
    }

    async fn grant_lookup(
        &self,
        owner: Address,
        grantee: Address,
    ) -> anyhow::Result<Option<SandboxGrant>> {
        self.ways.grant_lookup(owner, grantee).await
    }

    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        self.ways.relay_grant(envelope, body, revoke).await
    }

    async fn start_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.ways.start_as_app(seal_id, sandbox_id).await
    }

    async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
        self.ways.stop_as_app(seal_id, sandbox_id).await
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use crate::broker_mocks::{
        account_way, MockBroker, MockProviders, BROKER_APP, BROKER_SIGNER, PROVIDER_APP,
        PROVIDER_SIGNER,
    };
    use crate::crypto::RealCrypto;
    use crate::mocks::signed_request;
    use crate::placements::{CreateNotes, InMemoryCreateNotes};
    use crate::types::{SandboxCreateResponse, SandboxInfo};
    use alloy::primitives::Bytes;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};

    const DEPOSIT: Address = Address::repeat_byte(0xd0);
    const OWNER: [u8; 32] = [7; 32];

    struct Deposit {
        identity: Option<anyhow::Result<Address, String>>,
        statement: Option<Bytes>,
        provider_identity: Option<SandboxServiceIdentity>,
        calls: Mutex<Vec<&'static str>>,
        refuse: AtomicBool,
    }

    impl Deposit {
        fn up() -> Arc<Self> {
            Arc::new(Self {
                identity: Some(Ok(DEPOSIT)),
                statement: Some(Bytes::from_static(b"deposit statement")),
                provider_identity: None,
                calls: Mutex::new(Vec::new()),
                refuse: AtomicBool::new(false),
            })
        }

        fn down() -> Arc<Self> {
            Arc::new(Self {
                identity: Some(Err("the deposit provider is down".into())),
                statement: None,
                provider_identity: None,
                calls: Mutex::new(Vec::new()),
                refuse: AtomicBool::new(false),
            })
        }

        /// Up, but asked for the statement of somebody else.
        fn without_statement() -> Arc<Self> {
            let mut deposit = Self::up();
            Arc::get_mut(&mut deposit).unwrap().statement = None;
            deposit
        }

        fn with_identity(mut self: Arc<Self>, identity: SandboxServiceIdentity) -> Arc<Self> {
            let raw = Arc::get_mut(&mut self).unwrap();
            raw.provider_identity = Some(identity);
            self
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().clone()
        }

        fn note(&self, call: &'static str) -> anyhow::Result<()> {
            self.calls.lock().unwrap().push(call);
            anyhow::ensure!(
                !self.refuse.load(Ordering::SeqCst),
                "deposit provider: {call} refused"
            );
            Ok(())
        }
    }

    #[async_trait]
    impl SandboxClient for Deposit {
        async fn attestor_tls_statement(&self, provider: Address) -> Result<Bytes, RelayError> {
            self.note("tls").map_err(|_| RelayError::Unavailable)?;
            let _ = provider;
            if matches!(&self.identity, Some(Err(_))) {
                return Err(RelayError::Unavailable);
            }
            self.statement.clone().ok_or(RelayError::UnknownProvider)
        }

        async fn authenticated_service_identity(
            &self,
            _sandbox_id: &str,
        ) -> anyhow::Result<Option<SandboxServiceIdentity>> {
            self.note("identity")?;
            Ok(self.provider_identity.clone())
        }

        async fn service_identity(&self) -> anyhow::Result<Option<(Address, String)>> {
            self.note("service_identity")?;
            match &self.identity {
                Some(Ok(provider)) => Ok(Some((*provider, "https://deposit.test".into()))),
                Some(Err(why)) => anyhow::bail!("{why}"),
                None => std::future::pending().await,
            }
        }

        async fn create(
            &self,
            seal_id: SealId,
            _envelope: &SandboxEnvelope,
            _ticket: Option<&str>,
        ) -> anyhow::Result<SandboxCreateResponse> {
            let _ = seal_id;
            self.note("create")?;
            Ok(SandboxCreateResponse {
                id: "deposit-1".into(),
                state: Some("started".into()),
                created_at: None,
                container_pubkey: None,
            })
        }

        async fn start(&self, _seal: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            self.note("start").map_err(Into::into)
        }

        async fn stop(&self, _seal: SealId, _envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            self.note("stop").map_err(Into::into)
        }

        async fn admin_delete(&self, _sandbox_id: &str) -> anyhow::Result<()> {
            self.note("admin_delete").map_err(Into::into)
        }

        async fn get_sandbox(&self, _sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
            self.note("get_sandbox")?;
            Ok(Some(SandboxInfo {
                id: "deposit-1".into(),
                state: "started".into(),
                desired_state: Some("started".into()),
                stop_reason: None,
            }))
        }

        async fn grant_lookup(
            &self,
            _owner: Address,
            _grantee: Address,
        ) -> anyhow::Result<Option<SandboxGrant>> {
            self.note("grant_lookup")?;
            Ok(None)
        }

        async fn relay_grant(
            &self,
            _envelope: &SandboxEnvelope,
            _body: Option<&str>,
            _revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            self.note("relay_grant")?;
            Ok((200, "{}".into()))
        }

        async fn start_as_app(&self, _seal: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
            self.note("start_as_app").map_err(Into::into)
        }

        async fn stop_as_app(&self, _seal: SealId, _sandbox_id: &str) -> anyhow::Result<()> {
            self.note("stop_as_app").map_err(Into::into)
        }
    }

    struct RefusingGuard;

    #[async_trait]
    impl ProvisionGuard for RefusingGuard {
        async fn still_trusted(&self) -> anyhow::Result<()> {
            anyhow::bail!("this attestor is no longer trusted")
        }
    }

    struct FailingPlacements(Arc<dyn PlacementRepo>);

    #[async_trait]
    impl PlacementRepo for FailingPlacements {
        async fn record(&self, _placement: &Placement) -> anyhow::Result<()> {
            anyhow::bail!("the placements table is down")
        }
        async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<Placement>> {
            self.0.get(sandbox_id).await
        }
        async fn get_many(
            &self,
            sandbox_ids: &[String],
        ) -> anyhow::Result<HashMap<String, Placement>> {
            self.0.get_many(sandbox_ids).await
        }
    }

    struct Routed {
        ways: Arc<SandboxWays>,
        broker: Arc<MockBroker>,
        providers: Arc<MockProviders>,
        deposit: Arc<Deposit>,
        placements: Arc<crate::broker::InMemoryPlacementRepo>,
        notes: Arc<InMemoryCreateNotes>,
        broker_app: String,
    }

    fn routed(deposit: Arc<Deposit>, broker: Option<Arc<MockBroker>>) -> Routed {
        let broker = broker.unwrap_or_else(MockBroker::new);
        let providers = MockProviders::new();
        let placements = crate::broker::in_memory_placements();
        let notes = InMemoryCreateNotes::new();
        let ways = Arc::new(
            SandboxWays::new(
                deposit.clone(),
                Some((
                    BROKER_APP.into(),
                    account_way(broker.clone(), providers.clone()),
                )),
                placements.clone(),
                InMemorySpentEnvelopes::new(),
            )
            .with_crypto(Arc::new(RealCrypto::new_for_test([0; 32])))
            .with_notes(notes.clone())
            .with_create_body(
                vec![8080],
                "https://attestor.test".into(),
                vec![("CHAIN_RPC_URL".into(), "http://rpc.test".into())],
            )
            .with_image_hashes(BTreeMap::from([(
                "hashed-snapshot".to_string(),
                format!("sha256:{}", "a".repeat(64)),
            )]))
            .with_deposit_provider(DEPOSIT),
        );
        Routed {
            ways,
            broker,
            providers,
            deposit,
            placements,
            notes,
            broker_app: BROKER_APP.into(),
        }
    }

    fn world() -> Routed {
        routed(Deposit::up(), None)
    }

    fn owner() -> Address {
        signed_request(&OWNER, json!({})).wallet_address
    }

    fn create_envelope(payload: serde_json::Value) -> SandboxEnvelope {
        signed_request(
            &OWNER,
            json!({
                "action": "create",
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": "n-create",
                "payload": payload,
                "provider": format!("{BROKER_SIGNER:#x}"),
                "resource_id": "",
            }),
        )
    }

    fn call_envelope(action: &str, id: &str, nonce: &str) -> SandboxEnvelope {
        call_envelope_for(Some(format!("{BROKER_SIGNER:#x}")), action, id, nonce)
    }

    fn call_envelope_for(
        provider: Option<String>,
        action: &str,
        id: &str,
        nonce: &str,
    ) -> SandboxEnvelope {
        signed_request(
            &OWNER,
            json!({
                "action": action,
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": nonce,
                "payload": {},
                "provider": provider,
                "resource_id": id,
            }),
        )
    }

    async fn placed(r: &Routed, id: &str) -> Placement {
        r.broker.next_id.lock().unwrap().replace(id.to_string());
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        r.ways
            .create(SealId::repeat_byte(1), &envelope, Some("boot"))
            .await
            .unwrap();
        r.placements.get(id).await.unwrap().unwrap()
    }

    async fn create_body_of(r: &Routed) -> serde_json::Value {
        let envelope = create_envelope(json!({
            "snapshot": "hashed-snapshot",
            "max_hourly_micros": 20000,
            "env": {"API_KEY": "k"},
            "sealed": false,
            "sealed_only": false,
            "name": "agent",
        }));
        r.ways
            .create(SealId::repeat_byte(1), &envelope, Some("boot"))
            .await
            .unwrap();
        match r.broker.calls().first() {
            Some(crate::broker_mocks::BrokerCall::Create { body, .. }) => body.clone(),
            other => panic!("no create at the broker: {other:?}"),
        }
    }

    fn bad(error: &anyhow::Error, says: &str) -> String {
        let text = format!("{error:#}");
        assert!(text.contains(says), "{text}");
        text
    }

    /// What the worker reads as "sign again", from either way.
    fn never_sent(error: &anyhow::Error, says: &str) {
        let refused = error.downcast_ref::<SandboxError>();
        let refused = refused.unwrap_or_else(|| panic!("{error:#}"));
        assert_eq!(refused.status, None, "{refused}");
        assert!(refused.message.contains(says), "{refused}");
    }

    #[tokio::test]
    async fn an_account_create_signs_the_bodys_shared_parts_and_its_own() {
        let r = world();
        let body = create_body_of(&r).await;
        assert_eq!(
            body["seal_id"],
            hex::encode(SealId::repeat_byte(1).as_slice())
        );
        assert_eq!(body["sealed"], true);
        assert_eq!(body["sealed_only"], true);
        assert_eq!(body["providers"], json!(["provider-app"]));
        assert_eq!(body["image_hash"], format!("sha256:{}", "a".repeat(64)));
        assert!(body.get("snapshot").is_none(), "{body}");
        assert_eq!(body["name"], "agent");
        assert_eq!(
            body["env"],
            json!({
                "API_KEY": "k",
                "ATTESTOR_URL": "https://attestor.test",
                "CHAIN_RPC_URL": "http://rpc.test",
                "SEAL_BOOT_TICKET": "boot",
            }),
            "{body}"
        );
        assert_eq!(body["publicPorts"], json!([8080]));
        assert_eq!(
            r.notes.notes_of(owner()).await.unwrap().len(),
            1,
            "the note is written before the create is sent"
        );
    }

    #[tokio::test]
    async fn the_placement_is_written_before_the_caller_learns_the_id() {
        let r = world();
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let seal = SealId::repeat_byte(1);
        let placed = r.ways.create(seal, &envelope, None).await.unwrap();
        assert_eq!(placed.id, "placed-1");
        let placement = r.placements.get("placed-1").await.unwrap().unwrap();
        assert_eq!(placement.broker_app_id, r.broker_app);
        assert_eq!(placement.payer, owner());
        assert_eq!(placement.seal_id, seal);
        assert_eq!(
            placement.preview_urls,
            BTreeMap::from([(8080u16, format!("https://8080-placed-1.provider.test"))])
        );

        let refusing = routed(Deposit::up(), None);
        refusing
            .broker
            .next_id
            .lock()
            .unwrap()
            .replace("placed-2".into());
        let failing = Arc::new(FailingPlacements(
            refusing.placements.clone() as Arc<dyn PlacementRepo>
        ));
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let w2 = SandboxWays::new(
            refusing.deposit.clone(),
            Some((
                BROKER_APP.into(),
                account_way(refusing.broker.clone(), refusing.providers.clone()),
            )),
            failing,
            InMemorySpentEnvelopes::new(),
        )
        .with_crypto(Arc::new(RealCrypto::new_for_test([0; 32])))
        .with_notes(refusing.notes.clone());
        let error = w2
            .create(SealId::repeat_byte(2), &envelope, None)
            .await
            .unwrap_err();
        bad(&error, "placements table is down");
        let calls = refusing.broker.calls();
        assert!(
            matches!(
                calls.as_slice(),
                [crate::broker_mocks::BrokerCall::Create { .. }, crate::broker_mocks::BrokerCall::Delete(id)] if id == "placed-2"
            ),
            "{calls:?}"
        );
        assert!(
            refusing.broker.orders.lock().unwrap().is_empty(),
            "the sandbox nobody tracks is deleted at the broker"
        );
    }

    #[tokio::test]
    async fn a_refusal_below_500_settles_the_note_and_one_above_keeps_it() {
        let r = world();
        r.broker.refuse("create", 403, "no_grant", "create");
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let error = r
            .ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap_err();
        bad(&error, "no_grant");
        assert!(
            r.notes.notes_of(owner()).await.unwrap().is_empty(),
            "a refusal below 500 settles the note"
        );

        let r = world();
        r.broker.refuse("create", 502, "", "");
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        assert!(r
            .ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .is_err());
        assert_eq!(
            r.notes.notes_of(owner()).await.unwrap().len(),
            1,
            "a failure above keeps the note for the pass"
        );
    }

    #[tokio::test]
    async fn a_lost_create_answer_keeps_its_note_and_its_order() {
        let r = world();
        r.broker.loses_create_answers.store(true, Ordering::SeqCst);
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let error = r
            .ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap_err();
        bad(&error, "no answer");
        assert_eq!(r.notes.notes_of(owner()).await.unwrap().len(), 1);
        assert!(
            !r.broker.orders.lock().unwrap().is_empty(),
            "the order nobody knows stays with the broker"
        );
    }

    #[tokio::test]
    async fn nobody_is_left_when_no_provider_can_host_the_agent() {
        let r = world();
        r.providers
            .no_reports
            .lock()
            .unwrap()
            .insert(PROVIDER_APP.into());
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let error = r
            .ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap_err();
        bad(&error, "no_provider");
        assert_eq!(r.broker.calls(), vec![]);
        assert!(
            r.notes.notes_of(owner()).await.unwrap().is_empty(),
            "nothing was noted"
        );
        r.providers.no_reports.lock().unwrap().clear();
        let again =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        r.ways
            .create(SealId::repeat_byte(1), &again, None)
            .await
            .expect("the envelope was refused before it was spent");
    }

    #[tokio::test]
    async fn the_payer_names_providers_and_ready_narrows_them() {
        let r = world();
        let envelope = create_envelope(json!({
            "snapshot": "hashed-snapshot",
            "max_hourly_micros": 20000,
            "providers": ["provider-app", "somewhere-else"],
        }));
        r.ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap();
        match r.broker.calls().first() {
            Some(crate::broker_mocks::BrokerCall::Create { body, .. }) => {
                assert_eq!(body["providers"], json!(["provider-app"]));
            }
            other => panic!("{other:?}"),
        }

        let r = world();
        let envelope = create_envelope(json!({
            "snapshot": "hashed-snapshot",
            "providers": ["nowhere"],
        }));
        let error = r
            .ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap_err();
        bad(&error, "no_provider");
        assert_eq!(r.broker.calls(), vec![]);
    }

    #[tokio::test]
    async fn a_snapshot_without_an_image_hash_stays_by_name() {
        let r = world();
        let envelope = create_envelope(json!({"snapshot": "by-name", "max_hourly_micros": 20000}));
        r.ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap();
        match r.broker.calls().first() {
            Some(crate::broker_mocks::BrokerCall::Create { body, .. }) => {
                assert_eq!(body["snapshot"], "by-name");
                assert!(body.get("image_hash").is_none(), "{body}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_create_that_names_the_deposit_way_touches_no_broker() {
        let r = world();
        let envelope = signed_request(
            &OWNER,
            json!({
                "action": "create",
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": "n",
                "payload": {"snapshot": "s", "max_hourly_micros": 20000},
                "provider": format!("{DEPOSIT:#x}"),
                "resource_id": "",
            }),
        );
        let placed = r
            .ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap();
        assert_eq!(placed.id, "deposit-1");
        assert_eq!(r.broker.calls(), vec![]);
        assert!(r.notes.notes_of(owner()).await.unwrap().is_empty());

        let no_seller = create_envelope_for(None, "n2");
        let placed = r
            .ways
            .create(SealId::repeat_byte(1), &no_seller, None)
            .await
            .unwrap();
        assert_eq!(placed.id, "deposit-1");
        assert_eq!(r.broker.calls(), vec![]);
    }

    fn fresh_create_envelope() -> SandboxEnvelope {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        signed_request(
            &OWNER,
            json!({
                "action": "create",
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": format!("n-create-{n}"),
                "payload": {"snapshot": "hashed-snapshot", "max_hourly_micros": 20000},
                "provider": format!("{BROKER_SIGNER:#x}"),
                "resource_id": "",
            }),
        )
    }

    fn create_envelope_for(provider: Option<String>, nonce: &str) -> SandboxEnvelope {
        signed_request(
            &OWNER,
            json!({
                "action": "create",
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": nonce,
                "payload": {"snapshot": "s", "max_hourly_micros": 20000},
                "provider": provider,
                "resource_id": "",
            }),
        )
    }

    #[tokio::test]
    async fn a_create_fails_when_this_attestor_could_no_longer_provision() {
        let r = world();
        let r2 = Routed {
            broker: r.broker.clone(),
            providers: r.providers.clone(),
            deposit: r.deposit.clone(),
            placements: r.placements.clone(),
            notes: r.notes.clone(),
            broker_app: r.broker_app.clone(),
            ways: Arc::new(
                SandboxWays::new(
                    r.deposit.clone(),
                    Some((
                        BROKER_APP.into(),
                        account_way(r.broker.clone(), r.providers.clone()),
                    )),
                    r.placements.clone(),
                    InMemorySpentEnvelopes::new(),
                )
                .with_crypto(Arc::new(RealCrypto::new_for_test([0; 32])))
                .with_notes(r.notes.clone())
                .with_provision_guard(Arc::new(RefusingGuard)),
            ),
        };
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let error = r2
            .ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap_err();
        bad(&error, "no longer trusted");
        assert_eq!(r2.broker.calls(), vec![]);
    }

    #[tokio::test]
    async fn one_envelope_buys_one_broker_call_even_of_two_workers() {
        let r = world();
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let seal = SealId::repeat_byte(1);
        let (one, two) = tokio::join!(
            r.ways.create(seal, &envelope, None),
            r.ways.create(seal, &envelope, None),
        );
        let oks = [&one, &two].iter().filter(|r| r.is_ok()).count();
        assert_eq!(oks, 1, "{one:?} {two:?}");
        assert_eq!(
            r.broker
                .calls()
                .iter()
                .filter(|call| matches!(call, crate::broker_mocks::BrokerCall::Create { .. }))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn start_and_stop_go_by_the_placement_and_spend_their_envelope() {
        let r = world();
        let placement = placed(&r, "sb-1").await;
        let start = call_envelope("start", "sb-1", "n-start");
        r.ways.start(placement.seal_id, &start).await.unwrap();
        match r.broker.calls().get(1) {
            Some(crate::broker_mocks::BrokerCall::Start(id)) => assert_eq!(id, "sb-1"),
            other => panic!("{other:?}"),
        }
        let again = r.ways.start(placement.seal_id, &start).await;
        never_sent(&again.unwrap_err(), "used already");
        assert_eq!(
            r.broker
                .calls()
                .iter()
                .filter(|c| matches!(c, crate::broker_mocks::BrokerCall::Start(_)))
                .count(),
            1,
            "the spent envelope never buys a second call"
        );

        let stop = call_envelope("stop", "sb-1", "n-stop");
        r.ways.stop(placement.seal_id, &stop).await.unwrap();
        assert!(matches!(
            r.broker.calls().last(),
            Some(crate::broker_mocks::BrokerCall::Stop(id)) if id == "sb-1"
        ));

        let to_deposit = signed_request(
            &OWNER,
            json!({
                "action": "stop",
                "expires_at": chrono::Utc::now().timestamp() + 180,
                "nonce": "n-3",
                "payload": {},
                "provider": format!("{DEPOSIT:#x}"),
                "resource_id": "sb-1",
            }),
        );
        let error = r
            .ways
            .stop(placement.seal_id, &to_deposit)
            .await
            .unwrap_err();
        never_sent(&error, "another way");
        let by_stranger = {
            let mut e = call_envelope("start", "sb-1", "n-4");
            e.wallet_address = Address::repeat_byte(9);
            e
        };
        let error = r
            .ways
            .start(placement.seal_id, &by_stranger)
            .await
            .unwrap_err();
        never_sent(&error, "only the wallet that pays");
    }

    #[tokio::test]
    async fn a_sandbox_without_a_row_never_reaches_the_broker() {
        let r = world();
        let to_deposit = call_envelope_for(Some(format!("{DEPOSIT:#x}")), "stop", "deposit-1", "n");
        r.ways
            .stop(SealId::repeat_byte(1), &to_deposit)
            .await
            .unwrap();
        r.ways.admin_delete("deposit-1").await.unwrap();
        r.ways.get_sandbox("deposit-1").await.unwrap();
        r.ways
            .start_as_app(SealId::repeat_byte(1), "deposit-1")
            .await
            .unwrap();
        r.ways
            .stop_as_app(SealId::repeat_byte(1), "deposit-1")
            .await
            .unwrap();
        let calls = r.deposit.calls();
        assert_eq!(calls.last(), Some(&"stop_as_app"), "{calls:?}");
        assert!(
            calls.iter().all(|call| {
                call.starts_with("stop")
                    || *call == "admin_delete"
                    || *call == "get_sandbox"
                    || *call == "start_as_app"
                    || *call == "service_identity"
            }),
            "{calls:?}"
        );
        assert_eq!(
            r.broker.calls().len(),
            0,
            "a sandbox without a row never reaches the broker"
        );
    }

    #[tokio::test]
    async fn a_placed_sandbox_never_reaches_the_deposit_client() {
        let r = world();
        placed(&r, "sb-1").await;
        let info = r.ways.get_sandbox("sb-1").await.unwrap();
        assert_eq!(info.as_ref().unwrap().state, "started");
        r.ways
            .start_as_app(SealId::repeat_byte(1), "sb-1")
            .await
            .unwrap();
        r.ways
            .stop_as_app(SealId::repeat_byte(1), "sb-1")
            .await
            .unwrap();
        r.ways.admin_delete("sb-1").await.unwrap();
        let calls = r.broker.calls();
        assert!(matches!(
            calls.get(0),
            Some(crate::broker_mocks::BrokerCall::Create { .. })
        ));
        assert!(
            matches!(calls.get(1), Some(crate::broker_mocks::BrokerCall::Get(id)) if id == "sb-1")
        );
        assert!(
            matches!(calls.get(2), Some(crate::broker_mocks::BrokerCall::Start(id)) if id == "sb-1")
        );
        assert!(
            matches!(calls.get(3), Some(crate::broker_mocks::BrokerCall::Stop(id)) if id == "sb-1")
        );
        assert!(
            matches!(calls.get(4), Some(crate::broker_mocks::BrokerCall::Delete(id)) if id == "sb-1")
        );
        assert!(
            r.deposit
                .calls()
                .iter()
                .all(|call| *call == "service_identity"),
            "the deposit client only answered who the seller is: {:?}",
            r.deposit.calls()
        );
    }

    #[tokio::test]
    async fn a_sandbox_of_another_or_unconfigured_broker_is_unavailable() {
        let r = world();
        let placement = placed(&r, "sb-1").await;
        r.placements
            .record(&Placement {
                sandbox_id: "sb-2".into(),
                broker_app_id: "last-years-broker".into(),
                ..placement.clone()
            })
            .await
            .unwrap();
        for error in [
            r.ways
                .admin_delete("sb-2")
                .await
                .map(drop::<()>)
                .unwrap_err(),
            r.ways
                .get_sandbox("sb-2")
                .await
                .map(drop::<Option<SandboxInfo>>)
                .unwrap_err(),
            r.ways
                .start_as_app(SealId::repeat_byte(1), "sb-2")
                .await
                .unwrap_err(),
        ] {
            bad(&error, "last-years-broker");
        }
        assert_eq!(r.broker.calls().len(), 1, "only the create");
        assert!(
            r.deposit
                .calls()
                .iter()
                .all(|call| *call == "service_identity"),
            "no seller is asked about another broker's sandbox: {:?}",
            r.deposit.calls()
        );

        let no_broker = SandboxWays::new(
            r.deposit.clone(),
            None,
            r.placements.clone(),
            InMemorySpentEnvelopes::new(),
        );
        let error = no_broker.admin_delete("sb-1").await.unwrap_err();
        bad(&error, "not the one in use");
        let error = no_broker
            .stop_as_app(SealId::repeat_byte(1), "sb-2")
            .await
            .unwrap_err();
        bad(&error, "last-years-broker");
    }

    #[tokio::test]
    async fn the_identity_of_a_placed_sandbox_is_its_providers() {
        let r = world();
        placed(&r, "sb-1").await;
        let identity = r
            .ways
            .authenticated_service_identity("sb-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(identity.provider, PROVIDER_SIGNER);
        assert_eq!(identity.app_id, PROVIDER_APP);

        let deposit_identity = SandboxServiceIdentity {
            provider: DEPOSIT,
            chain_id: 1,
            registry_address: Address::ZERO,
            app_id: "deposit-app".into(),
            registered_at: 1,
            expires_at: i64::MAX,
        };
        let r = routed(Deposit::up().with_identity(deposit_identity.clone()), None);
        let identity = r
            .ways
            .authenticated_service_identity("deposit-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(identity.provider, DEPOSIT);
    }

    fn router_cfg(broker: Option<crate::config::SandboxBroker>) -> crate::Config {
        crate::Config {
            chain_rpc: "http://rpc.test".into(),
            chain_id: 1,
            agentic_id_addr: "0x00000000000000000000000000000000000000a9"
                .parse()
                .unwrap(),
            canonical_addr: Address::ZERO,
            tapp_registry_addr: Address::ZERO,
            storage_indexer: "http://indexer.test".into(),
            sandbox_endpoint: "http://localhost:0".into(),
            mock_sandbox: true,
            attestor_public_url: "https://attestor.test".into(),
            db_url: String::new(),
            bind: "0.0.0.0:0".into(),
            job_retention_seconds: 3600,
            mock_tee: true,
            mock_app_private_key: None,
            mock_app_eth_address: None,
            mock_kms: true,
            mock_app_secret: None,
            mock_storage: true,
            tapp_ip: "127.0.0.1".into(),
            tapp_port: 0,
            app_id: None,
            kms_app_id: None,
            sandbox_app_id: None,
            sandbox_provider_addr: Some(DEPOSIT),
            sandbox_serving_addr: None,
            sandbox_broker: broker,
            storage_accounts: None,
            pq_keys_enabled: false,
            pq_data_keys_enabled: false,
            reputation_registry_addr: None,
            verified_feedback_addr: None,
            feedback_batcher_addr: None,
            clone_gate_addr: None,
            standard_clone_authorizer_addr: None,
            tee_data_verifier_addr: None,
            console_enabled: false,
            console_origins: vec![],
            secret_env_enabled: false,
            cli_latest: String::new(),
            cli_notes: String::new(),
            releases_file: String::new(),
            sandbox_snapshot: "hashed-snapshot".into(),
            sandbox_public_ports: vec![8080],
            frameworks: vec![],
            tapp_socket: None,
            chain_priority_fee_gwei: 2,
            chain_max_fee_gwei: 10,
            indexer_start_block: None,
            oss_key_prefix: "test".into(),
            sandbox_proxy_addr: "h.local:80".into(),
            agent_serve_port: 8080,
            agent_serve_path: "/hello".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    #[tokio::test]
    async fn the_router_is_built_the_same_way_with_and_without_a_broker() {
        let broker = crate::config::SandboxBroker {
            app_id: BROKER_APP.into(),
            url: "https://broker.test".into(),
            image_hashes: std::collections::BTreeMap::from([(
                "hashed-snapshot".to_string(),
                format!("sha256:{}", "a".repeat(64)),
            )]),
        };
        let ways = build_router(
            &router_cfg(Some(broker)),
            Deposit::up(),
            Arc::new(crate::crypto::RealCrypto::new_for_test([0; 32])),
            None,
            Some(account_way(MockBroker::new(), MockProviders::new())),
            crate::broker::in_memory_placements(),
            InMemorySpentEnvelopes::new(),
            InMemoryCreateNotes::new(),
        );
        assert!(ways.account().is_some());
        let envelope =
            create_envelope(json!({"snapshot": "hashed-snapshot", "max_hourly_micros": 20000}));
        let placed = ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap();
        assert_eq!(placed.id, "placed-1");
        assert_eq!(
            ways.placement("placed-1").await.unwrap().unwrap().payer,
            owner()
        );

        let ways = build_router(
            &router_cfg(None),
            Deposit::up(),
            Arc::new(crate::crypto::RealCrypto::new_for_test([0; 32])),
            None,
            None,
            crate::broker::in_memory_placements(),
            InMemorySpentEnvelopes::new(),
            InMemoryCreateNotes::new(),
        );
        assert!(ways.account().is_none());
        let envelope = create_envelope_for(None, "n");
        let placed = ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap();
        assert_eq!(placed.id, "deposit-1");
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_builds_the_router_has_the_providers_checked_at_once_and_every_minute() {
        let providers = MockProviders::new();
        let _ways = build_router(
            &router_cfg(Some(crate::config::SandboxBroker {
                app_id: BROKER_APP.into(),
                url: "https://broker.test".into(),
                image_hashes: Default::default(),
            })),
            Deposit::up(),
            Arc::new(crate::crypto::RealCrypto::new_for_test([0; 32])),
            None,
            Some(account_way(MockBroker::new(), providers.clone())),
            crate::broker::in_memory_placements(),
            InMemorySpentEnvelopes::new(),
            InMemoryCreateNotes::new(),
        );
        let looked = || providers.looked.load(Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(looked(), 1, "before the first create or price");
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        assert_eq!(looked(), 11);
    }

    #[tokio::test]
    async fn an_account_lifecycle_leaves_no_order_without_a_placement() {
        let r = world();
        let no_orphan_orders = |placed: &Routed| {
            let orders: Vec<String> = placed
                .broker
                .orders
                .lock()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            for id in orders {
                let placed = placed as &Routed;
                let row = placed.placements.get(&id);
                let row = futures::executor::block_on(row).unwrap();
                assert!(row.is_some(), "the order {id} has no placement");
            }
        };
        let envelope = fresh_create_envelope();
        r.ways
            .create(SealId::repeat_byte(1), &envelope, None)
            .await
            .unwrap();
        no_orphan_orders(&r);

        let stop = call_envelope("stop", "placed-1", "n-stop");
        r.ways.stop(SealId::repeat_byte(1), &stop).await.unwrap();
        no_orphan_orders(&r);

        let start = call_envelope("start", "placed-1", "n-start");
        r.ways.start(SealId::repeat_byte(1), &start).await.unwrap();
        no_orphan_orders(&r);

        let reset_stop = call_envelope("stop", "placed-1", "n-reset");
        r.ways
            .stop(SealId::repeat_byte(1), &reset_stop)
            .await
            .unwrap();
        r.ways
            .stop_as_app(SealId::repeat_byte(1), "placed-1")
            .await
            .unwrap();
        let again = fresh_create_envelope();
        r.ways
            .create(SealId::repeat_byte(1), &again, None)
            .await
            .unwrap();
        no_orphan_orders(&r);

        r.broker.down.store(true, Ordering::SeqCst);
        let during_outage = fresh_create_envelope();
        assert!(r
            .ways
            .create(SealId::repeat_byte(2), &during_outage, None)
            .await
            .is_err());
        r.broker.down.store(false, Ordering::SeqCst);
        no_orphan_orders(&r);
        let outaged = fresh_create_envelope();
        r.ways
            .create(SealId::repeat_byte(2), &outaged, None)
            .await
            .unwrap();
        no_orphan_orders(&r);
    }

    #[tokio::test]
    async fn an_app_call_without_a_grant_reads_as_grant_missing() {
        let r = world();
        placed(&r, "sb-1").await;
        r.broker.refuse("start", 403, "no_grant", "start");
        let error = r
            .ways
            .start_as_app(SealId::repeat_byte(1), "sb-1")
            .await
            .unwrap_err();
        let refused = error
            .downcast_ref::<SandboxError>()
            .expect("the grant refusal is a sandbox error");
        assert_eq!(refused.status, Some(403));
        assert!(
            refused.message.contains("has not allowed AgentDNA"),
            "{refused}"
        );
        r.ways
            .stop_as_app(SealId::repeat_byte(1), "sb-1")
            .await
            .expect("stopping needs no grant, so it still happens");
    }

    #[tokio::test]
    async fn an_agent_starts_and_stops_no_sandbox_of_another() {
        let r = world();
        placed(&r, "sb-1").await;
        let another = SealId::repeat_byte(2);
        let start = call_envelope("start", "sb-1", "n-1");
        let stop = call_envelope("stop", "sb-1", "n-2");
        for refused in [
            r.ways.start(another, &start).await,
            r.ways.stop(another, &stop).await,
            r.ways.start_as_app(another, "sb-1").await,
            r.ways.stop_as_app(another, "sb-1").await,
            r.ways.stop_the_row_sandbox(another, "sb-1", &stop).await,
        ] {
            bad(&refused.unwrap_err(), "was bought for another agent");
        }
        assert_eq!(r.broker.calls().len(), 1, "only the create was sent");
        let own = SealId::repeat_byte(1);
        r.ways.start(own, &start).await.expect("it was not spent");
    }

    #[tokio::test]
    async fn the_rows_sandbox_is_stopped_by_a_living_stop_only() {
        let r = world();
        placed(&r, "sb-1").await;
        let own = SealId::repeat_byte(1);
        for action in ["start", "delete", "reset"] {
            let signed = call_envelope(action, "sb-0", "n-1");
            let refused = r.ways.stop_the_row_sandbox(own, "sb-1", &signed).await;
            bad(&refused.unwrap_err(), "is for something else");
        }
        assert_eq!(r.broker.calls().len(), 1, "only the create was sent");
        let stop = call_envelope("stop", "sb-0", "n-1");
        let stopped = r.ways.stop_the_row_sandbox(own, "sb-1", &stop).await;
        stopped.expect("nothing was spent on the refused ones");
        assert_eq!(r.broker.calls().len(), 2);
    }

    #[test]
    fn an_offer_has_to_have_everything_that_is_asked_for() {
        let offer = crate::broker::SnapshotOffer {
            name: "base".into(),
            image_hash: "sha256:aa".into(),
            hourly_micros: Some(1),
            stopped_hourly_micros: Some(1),
        };
        for (asked, takes) in [
            (json!({}), true),
            (json!({"snapshot": "base"}), true),
            (json!({"image_hash": "sha256:aa"}), true),
            (json!({"snapshot": "base", "image_hash": "sha256:aa"}), true),
            (json!({"snapshot": null, "image_hash": "sha256:aa"}), true),
            (json!({"snapshot": "", "image_hash": null}), true),
            (json!({"snapshot": "base", "image_hash": "sha256:bb"}), false),
            (json!({"snapshot": "other", "image_hash": "sha256:aa"}), false),
            (json!({"snapshot": 5}), false),
        ] {
            assert_eq!(fits(asked.as_object().unwrap(), &offer), takes, "{asked}");
        }
    }

    #[tokio::test]
    async fn garbled_providers_place_an_agent_nowhere() {
        let r = world();
        let envelope = create_envelope(json!({"snapshot": "s", "providers": ["provider-app", 1]}));
        let create = r.ways.create(SealId::repeat_byte(1), &envelope, None);
        let error = create.await.unwrap_err();
        assert!(error.downcast_ref::<SandboxError>().is_some(), "{error}");
        bad(&error, "providers has to be a list of app ids");
        assert!(r.broker.calls().is_empty());
    }

    #[tokio::test]
    async fn only_public_addresses_of_a_provider_are_kept() {
        let r = world();
        *r.broker.preview_urls.lock().unwrap() = Some(BTreeMap::from([
            (8080, "https://8080-sb-1.provider.test/".to_string()),
            (3000, "javascript:alert".to_string()),
        ]));
        assert_eq!(
            placed(&r, "sb-1").await.preview_urls,
            BTreeMap::from([(8080, "https://8080-sb-1.provider.test".to_string())])
        );
    }

    #[tokio::test]
    async fn a_tls_statement_comes_from_whoever_has_it() {
        let unknown = Address::repeat_byte(0x77);
        let deposits = Ok("deposit statement");
        let unavailable = Err("Unavailable");
        for (directory_up, deposit, address, said) in [
            (false, Deposit::up(), DEPOSIT, deposits),
            (false, Deposit::up(), unknown, deposits),
            (false, Deposit::without_statement(), unknown, unavailable),
            (false, Deposit::down(), unknown, unavailable),
            (
                true,
                Deposit::without_statement(),
                unknown,
                Err("UnknownProvider"),
            ),
            (true, Deposit::down(), unknown, unavailable),
        ] {
            let r = routed(deposit, None);
            r.providers.down.store(!directory_up, Ordering::SeqCst);
            let statement = r.ways.attestor_tls_statement(address).await;
            let statement = statement.as_ref().map(|s| std::str::from_utf8(s).unwrap());
            let kind = statement.map_err(|error| format!("{error:?}"));
            assert_eq!(kind, said.map_err(String::from), "{directory_up} {address}");
            let asked = r.providers.asked.lock().unwrap().clone();
            assert!(!asked.contains(&DEPOSIT), "it is known without a question");
        }
    }

    #[tokio::test]
    async fn a_tls_statement_goes_to_the_directory_first() {
        let r = world();
        r.providers
            .statements
            .lock()
            .unwrap()
            .insert(PROVIDER_SIGNER, Bytes::from_static(b"directory"));
        let statement = r
            .ways
            .attestor_tls_statement(PROVIDER_SIGNER)
            .await
            .unwrap();
        assert_eq!(statement.as_ref(), b"directory");
        assert!(
            r.deposit.calls().is_empty(),
            "a provider of the directory never waits for the deposit client"
        );

        let unknown = Address::repeat_byte(0x77);
        let statement = r.ways.attestor_tls_statement(unknown).await.unwrap();
        assert_eq!(statement.as_ref(), b"deposit statement");
        assert_eq!(r.deposit.calls(), vec!["tls"]);

        let r = routed(Deposit::down(), None);
        r.providers
            .statements
            .lock()
            .unwrap()
            .insert(PROVIDER_SIGNER, Bytes::from_static(b"directory"));
        let statement = r
            .ways
            .attestor_tls_statement(PROVIDER_SIGNER)
            .await
            .unwrap();
        assert_eq!(
            statement.as_ref(),
            b"directory",
            "the deposit provider being down stops nobody"
        );
        let error = r.ways.attestor_tls_statement(unknown).await;
        assert!(matches!(error, Err(RelayError::Unavailable)), "{error:?}");
        let deposit_itself = r.ways.attestor_tls_statement(DEPOSIT).await;
        assert!(deposit_itself.is_err(), "the deposit provider is down");
    }
}
