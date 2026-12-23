//! Which of the two ways a sandbox call goes: to the deposit provider
//! (`sandbox::HttpSandbox`) or to the sandbox broker (`broker::AccountWay`).
//!
//! A create goes where its envelope says, a sandbox where it was created
//! ([`Placement`]). The deposit provider checks a relayed envelope itself; the
//! broker never sees one, so what the provider would check is checked here.

use crate::broker::{AccountWay, InMemoryPlacementRepo, Placement, PlacementRepo};
use crate::sandbox::{verify_envelope, CanonicalSignedMessage, SandboxError};
use crate::traits::{CryptoModule, SandboxClient};
use crate::types::SandboxEnvelope;
use alloy::primitives::Address;
use async_trait::async_trait;
use base64::Engine as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// How far ahead a signed request may expire, as 0g-sandbox has it.
const LONGEST_REQUEST_SECS: i64 = 300;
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

#[derive(Default)]
pub struct InMemorySpentEnvelopes(Mutex<HashMap<(Address, String), i64>>);

impl InMemorySpentEnvelopes {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

#[async_trait]
impl SpentEnvelopes for InMemorySpentEnvelopes {
    async fn spend(&self, wallet: Address, nonce: &str, expires_at: i64) -> anyhow::Result<bool> {
        let mut spent = self.0.lock().unwrap();
        Ok(spent
            .insert((wallet, nonce.to_string()), expires_at)
            .is_none())
    }

    async fn is_spent(&self, wallet: Address, nonce: &str) -> anyhow::Result<bool> {
        let spent = self.0.lock().unwrap();
        Ok(spent.contains_key(&(wallet, nonce.to_string())))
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
}

impl Refused {
    /// The `error` of a route's answer.
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongSeller => "wrong_seller",
            Self::NotThePayer(_) => "not_the_payer",
            Self::Unavailable(_) => "sandbox_broker_unavailable",
            Self::Request(_) => "bad_request",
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
        }
    }
}

impl std::error::Error for Refused {}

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

struct Account {
    app_id: String,
    way: AccountWay,
    /// The answer of [`SandboxWays::signer_shown`] and how long it stands.
    shown: tokio::sync::Mutex<Option<(Instant, Option<Address>)>>,
}

pub struct SandboxWays {
    deposit: Arc<dyn SandboxClient>,
    account: Option<Account>,
    placements: Arc<dyn PlacementRepo>,
    spent: Arc<dyn SpentEnvelopes>,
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
        }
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
    /// ask at once; a lookup that takes longer goes on for the next one.
    pub async fn signer_shown(&self) -> Option<Address> {
        let account = self.account.as_ref()?;
        let mut shown = account.shown.lock().await;
        if let Some((until, signer)) = *shown {
            if Instant::now() < until {
                return signer;
            }
        }
        let broker = account.way.broker.clone();
        let lookup = tokio::spawn(async move { broker.identity().await });
        let signer = match tokio::time::timeout(SIGNER_WAITS, lookup).await {
            Ok(Ok(Ok(identity))) => Some(identity.signer),
            _ => None,
        };
        let stands = match signer {
            Some(_) => SIGNER_KEPT,
            None => SIGNER_ASKED_AGAIN,
        };
        *shown = Some((Instant::now() + stands, signer));
        signer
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
    /// settled it: one that is down does not hold up the other's customers.
    async fn seller(&self, account: &AccountWay, named: Address) -> anyhow::Result<Way> {
        let broker = account.broker.identity();
        let deposit = self.deposit.service_identity();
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
        if let Some(error) = unknown {
            tracing::warn!(%error, %named, "sandbox broker not authenticated; a create names neither seller for certain");
        }
        Err(Refused::Unavailable(BROKER_UNAVAILABLE.into()).into())
    }

    /// For a route, before it takes on a create whose signature it verified.
    pub async fn check_create(
        &self,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
    ) -> anyhow::Result<Way> {
        let way = self.check_deploy(envelope, signed).await?;
        if way == Way::Account {
            self.check_unspent(envelope, signed).await?;
        }
        Ok(way)
    }

    /// The same for a request with an idempotency key. Sent a second time it
    /// brings an envelope that was used by then, and is answered with what the
    /// first one made.
    pub async fn check_deploy(
        &self,
        envelope: &SandboxEnvelope,
        signed: &CanonicalSignedMessage,
    ) -> anyhow::Result<Way> {
        let way = self.way_of_create(signed).await?;
        if way == Way::Account {
            check_request(envelope, envelope.wallet_address, signed, Signed::Create)?;
        }
        Ok(way)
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
        self.check_seller(self.account_of(&placement)?, signed)
            .await?;
        check_request(envelope, wallet, signed, call)?;
        self.check_unspent(envelope, signed).await?;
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
        let not_sent = |error: anyhow::Error| match error.downcast::<Refused>() {
            Ok(Refused::Unavailable(why)) => anyhow::anyhow!(why),
            Ok(refused) => SandboxError {
                op: call.action().into(),
                status: None,
                message: refused.to_string(),
            }
            .into(),
            Err(other) => other,
        };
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
        self.check_seller(account, &signed)
            .await
            .map_err(not_sent)?;
        check_request(envelope, envelope.wallet_address, &signed, call)
            .map_err(|error| not_sent(error.into()))?;
        if !self
            .spent
            .spend(envelope.wallet_address, &signed.nonce, signed.expires_at)
            .await?
        {
            return Err(not_sent(ALREADY_USED.into()));
        }
        Ok(signed)
    }

    async fn check_seller(
        &self,
        account: &AccountWay,
        signed: &CanonicalSignedMessage,
    ) -> anyhow::Result<()> {
        let broker = account.broker.identity().await.map_err(|error| {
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
        anyhow::ensure!(
            !self
                .spent
                .is_spent(envelope.wallet_address, &signed.nonce)
                .await?,
            ALREADY_USED
        );
        Ok(())
    }
}

const BROKER_UNAVAILABLE: &str = "the sandbox broker is not available right now; try again";
const ALREADY_USED: Refused = Refused::Request("the signed request was used already; sign again");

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
    if signed.action != call.action() {
        return Err(Refused::Request("the signed request is for something else"));
    }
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
    if signed.nonce.is_empty() || signed.nonce.len() > 128 {
        return Err(Refused::Request(
            "the signed request needs a nonce of 1 to 128 characters",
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

    /// The deposit provider: `Some` answers at once, `None` never.
    struct Deposit(Option<anyhow::Result<Address, String>>);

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
        async fn get_sandbox(&self, _: &str) -> anyhow::Result<Option<SandboxInfo>> {
            unreachable!()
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
        ways: SandboxWays,
        broker: Arc<MockBroker>,
        placements: Arc<InMemoryPlacementRepo>,
        crypto: crate::crypto::RealCrypto,
    }

    fn world_with(deposit: Option<anyhow::Result<Address, String>>) -> World {
        let broker = MockBroker::new();
        let placements = Arc::new(InMemoryPlacementRepo::default());
        World {
            ways: SandboxWays::new(
                Arc::new(Deposit(deposit)),
                Some((
                    BROKER_APP.into(),
                    account_way(broker.clone(), MockProviders::new()),
                )),
                placements.clone(),
                InMemorySpentEnvelopes::new(),
            ),
            broker,
            placements,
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
            "payload": {"snapshot": "s"},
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
        let ways = SandboxWays::deposit_only(Arc::new(Deposit(None)));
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
        assert_eq!(signed.unwrap().payload, json!({"snapshot": "s"}));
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

    #[tokio::test]
    async fn a_repeated_deploy_may_bring_the_envelope_the_first_one_used() {
        let w = world();
        let envelope = request(&OWNER, "create", "", json!({}));
        w.ways
            .admit(&envelope, Signed::Create, &w.crypto)
            .await
            .unwrap();
        let signed = read(&envelope);
        assert_eq!(
            w.ways.check_deploy(&envelope, &signed).await.unwrap(),
            Way::Account
        );
        assert_eq!(
            refusal(w.ways.check_create(&envelope, &signed).await),
            ALREADY_USED
        );
        let late = request(&OWNER, "create", "", json!({"expires_at": 1}));
        assert!(matches!(
            refusal(w.ways.check_deploy(&late, &read(&late)).await),
            Refused::Request(_)
        ));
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
