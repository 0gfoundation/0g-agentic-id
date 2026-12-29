//! A sandbox broker and a provider directory in memory, for tests.

use crate::attestor_tls::RelayError;
use crate::broker::{
    away, never_left, AccountWay, BrokerApi, BrokerError, BrokerIdentity, Offer, Ordered,
    PayerAccount, Placed, ProviderDirectory, SnapshotOffer,
};
use crate::identity::SandboxServiceIdentity;
use crate::sandbox::SandboxGrant;
use crate::types::{SandboxCreateResponse, SandboxEnvelope, SandboxInfo, SealId};
use alloy::primitives::{Address, Bytes};
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const BROKER_APP: &str = "broker-app";
pub const BROKER_SIGNER: Address = Address::repeat_byte(0xb0);
pub const PROVIDER_APP: &str = "provider-app";
pub const PROVIDER_SIGNER: Address = Address::repeat_byte(0x9a);

/// One call the broker received, in order.
#[derive(Clone, Debug, PartialEq)]
pub enum BrokerCall {
    Create {
        seal_id: SealId,
        payer: Address,
        body: serde_json::Value,
    },
    Start(String),
    Stop(String),
    Delete(String),
    Get(String),
    OrderedFor(Address),
    PayerAccount(Address),
    Grant(Address),
    RelayGrant {
        wallet: Address,
        signed_message_b64: String,
        signature: Bytes,
        body: Option<String>,
        revoke: bool,
    },
    RelayAccount {
        wallet: Address,
        signed_message_b64: String,
        signature: Bytes,
    },
}

#[derive(Clone, Debug)]
pub struct MockOrder {
    pub seal_id: SealId,
    pub payer: Address,
    pub state: String,
    pub desired_state: Option<String>,
    pub ordered_at: Option<i64>,
}

pub struct MockBroker {
    pub calls: Mutex<Vec<BrokerCall>>,
    pub orders: Mutex<BTreeMap<String, MockOrder>>,
    /// The next create's sandbox id; `placed-1`, `placed-2`, … when None.
    pub next_id: Mutex<Option<String>>,
    pub container_pubkey: Mutex<Option<Vec<u8>>>,
    pub provider_app_id: Mutex<String>,
    /// What providers name as public addresses, when not the usual ones.
    pub preview_urls: Mutex<Option<BTreeMap<u16, String>>>,
    pub grants: Mutex<HashMap<Address, SandboxGrant>>,
    pub accounts: Mutex<HashMap<Address, PayerAccount>>,
    pub offers: Mutex<Vec<Offer>>,
    pub relay_answer: Mutex<(u16, String)>,
    /// Refuses every call of an operation (`create`, `start`, …) while set.
    refusals: Mutex<HashMap<&'static str, BrokerError>>,
    /// No call gets an answer while set, `identity` included.
    pub down: AtomicBool,
    /// No call ever returns while set, `identity` included.
    pub silent: AtomicBool,
    /// Nobody can verify the broker while set: only what goes by its last
    /// identity gets an answer.
    pub unverified: AtomicBool,
    /// How long calls of an operation (`grant`, `stop`, …) take.
    pub takes: Mutex<HashMap<&'static str, Duration>>,
    pub signer: Mutex<Address>,
    /// A create places its order, but its answer is lost.
    pub loses_create_answers: AtomicBool,
    /// Sandboxes the list knows no label of: their provider does not answer.
    pub unlabelled: Mutex<HashSet<String>>,
    /// What a create's answer names as the locked price, when not the usual
    /// "no price named".
    pub hourly_micros: Mutex<Option<i64>>,
    pub stopped_hourly_micros: Mutex<Option<i64>>,
    /// Runs with every call before it is answered; its error is the answer.
    pub meanwhile: Mutex<Option<Box<dyn Fn(&BrokerCall) -> anyhow::Result<()> + Send>>>,
    placed: Mutex<u32>,
}

impl MockBroker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Default::default(),
            orders: Default::default(),
            next_id: Default::default(),
            container_pubkey: Default::default(),
            provider_app_id: Mutex::new(PROVIDER_APP.into()),
            preview_urls: Default::default(),
            grants: Default::default(),
            accounts: Default::default(),
            offers: Default::default(),
            relay_answer: Mutex::new((200, "{}".into())),
            refusals: Default::default(),
            down: AtomicBool::new(false),
            silent: AtomicBool::new(false),
            unverified: AtomicBool::new(false),
            takes: Default::default(),
            signer: Mutex::new(BROKER_SIGNER),
            loses_create_answers: AtomicBool::new(false),
            unlabelled: Default::default(),
            hourly_micros: Default::default(),
            stopped_hourly_micros: Default::default(),
            meanwhile: Default::default(),
            placed: Mutex::new(0),
        })
    }

    /// Answers every `op` with `status` and `{"error": code, "reason": detail}`.
    pub fn refuse(&self, op: &'static str, status: u16, code: &str, detail: &str) {
        let refusal = BrokerError {
            op,
            status,
            code: code.into(),
            detail: detail.into(),
            excluded_max_hourly: 0,
        };
        self.refusals.lock().unwrap().insert(op, refusal);
    }

    pub fn accept(&self, op: &'static str) {
        self.refusals.lock().unwrap().remove(op);
    }

    /// Lets this attestor order for `owner` until `valid_until`.
    pub fn allow(&self, owner: Address, actions: &[&str], valid_until: i64) {
        let grant = SandboxGrant {
            owner: format!("{owner:#x}"),
            grantee: format!("{:#x}", Address::repeat_byte(0xa7)),
            actions: actions.iter().map(|a| a.to_string()).collect(),
            valid_until,
            created_at: 0,
        };
        self.grants.lock().unwrap().insert(owner, grant);
    }

    pub fn calls(&self) -> Vec<BrokerCall> {
        self.calls.lock().unwrap().clone()
    }

    async fn take(&self, op: &'static str, call: BrokerCall) -> anyhow::Result<()> {
        self.calls.lock().unwrap().push(call.clone());
        if let Some(meanwhile) = self.meanwhile.lock().unwrap().as_ref() {
            meanwhile(&call)?;
        }
        self.answer(op).await
    }

    async fn answer(&self, op: &'static str) -> anyhow::Result<()> {
        if self.silent.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let takes = self.takes.lock().unwrap().get(op).copied();
        if let Some(takes) = takes {
            tokio::time::sleep(takes).await;
        }
        if self.down.load(Ordering::SeqCst) {
            return Err(away(anyhow::anyhow!("sandbox broker {op}: no answer")));
        }
        let by_last_identity = ["known_identity", "stop", "delete", "get", "ordered_for"];
        if self.unverified.load(Ordering::SeqCst) && !by_last_identity.contains(&op) {
            return Err(never_left(away(anyhow::anyhow!(
                "sandbox broker {op}: nobody can verify it"
            ))));
        }
        match self.refusals.lock().unwrap().get(op) {
            Some(refusal) => Err(refusal.clone().into()),
            None => Ok(()),
        }
    }

    fn named(&self) -> BrokerIdentity {
        BrokerIdentity {
            app_id: BROKER_APP.into(),
            signer: *self.signer.lock().unwrap(),
            base_url: "https://broker.test".into(),
            expires_at: chrono::Utc::now().timestamp() + 240,
        }
    }

    fn set_state(&self, op: &'static str, sandbox_id: &str, state: &str) -> anyhow::Result<()> {
        match self.orders.lock().unwrap().get_mut(sandbox_id) {
            Some(order) => {
                order.state = state.into();
                order.desired_state = Some(state.into());
                Ok(())
            }
            None => Err(BrokerError {
                excluded_max_hourly: 0,
                op,
                status: 404,
                code: "not_found".into(),
                detail: String::new(),
            }
            .into()),
        }
    }
}

#[async_trait]
impl BrokerApi for MockBroker {
    async fn identity(&self) -> anyhow::Result<BrokerIdentity> {
        self.answer("identity").await?;
        Ok(self.named())
    }

    async fn known_identity(&self) -> anyhow::Result<BrokerIdentity> {
        self.answer("known_identity").await?;
        Ok(self.named())
    }

    async fn create(
        &self,
        seal_id: SealId,
        payer: Address,
        body: &serde_json::Value,
    ) -> anyhow::Result<Placed> {
        self.take(
            "create",
            BrokerCall::Create {
                seal_id,
                payer,
                body: body.clone(),
            },
        )
        .await?;
        let id = self.next_id.lock().unwrap().take().unwrap_or_else(|| {
            let mut placed = self.placed.lock().unwrap();
            *placed += 1;
            format!("placed-{placed}")
        });
        self.orders.lock().unwrap().insert(
            id.clone(),
            MockOrder {
                seal_id,
                payer,
                state: "started".into(),
                desired_state: Some("started".into()),
                ordered_at: Some(chrono::Utc::now().timestamp()),
            },
        );
        anyhow::ensure!(
            !self.loses_create_answers.load(Ordering::SeqCst),
            "sandbox broker create: no answer"
        );
        let ports: Vec<u16> = body["publicPorts"]
            .as_array()
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(|p| p.as_u64())
                    .map(|p| p as u16)
                    .collect()
            })
            .unwrap_or_else(|| vec![8080]);
        let usual = ports
            .into_iter()
            .map(|port| (port, format!("https://{port}-{id}.provider.test")))
            .collect();
        Ok(Placed {
            preview_urls: self.preview_urls.lock().unwrap().clone().unwrap_or(usual),
            sandbox: SandboxCreateResponse {
                id,
                state: Some("started".into()),
                created_at: None,
                container_pubkey: self.container_pubkey.lock().unwrap().clone(),
            },
            provider_app_id: self.provider_app_id.lock().unwrap().clone(),
            hourly_micros: *self.hourly_micros.lock().unwrap(),
            stopped_hourly_micros: *self.stopped_hourly_micros.lock().unwrap(),
        })
    }

    async fn start(&self, sandbox_id: &str) -> anyhow::Result<()> {
        self.take("start", BrokerCall::Start(sandbox_id.into()))
            .await?;
        self.set_state("start", sandbox_id, "started")
    }

    async fn stop(&self, sandbox_id: &str) -> anyhow::Result<()> {
        self.take("stop", BrokerCall::Stop(sandbox_id.into()))
            .await?;
        self.set_state("stop", sandbox_id, "stopped")
    }

    async fn delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
        self.take("delete", BrokerCall::Delete(sandbox_id.into()))
            .await?;
        self.orders.lock().unwrap().remove(sandbox_id);
        Ok(())
    }

    async fn get(&self, sandbox_id: &str) -> anyhow::Result<Option<SandboxInfo>> {
        self.take("get", BrokerCall::Get(sandbox_id.into())).await?;
        Ok(self
            .orders
            .lock()
            .unwrap()
            .get(sandbox_id)
            .map(|order| SandboxInfo {
                id: sandbox_id.into(),
                state: order.state.clone(),
                desired_state: order.desired_state.clone(),
                            stop_reason: None,
            }))
    }

    async fn ordered_for(&self, payer: Address) -> anyhow::Result<Vec<Ordered>> {
        self.take("ordered_for", BrokerCall::OrderedFor(payer))
            .await?;
        Ok(self
            .orders
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, order)| order.payer == payer)
            .map(|(id, order)| Ordered {
                sandbox_id: id.clone(),
                seal_id: (!self.unlabelled.lock().unwrap().contains(id)).then_some(order.seal_id),
                ordered_at: order.ordered_at,
            })
            .collect())
    }

    async fn payer_account(&self, payer: Address) -> anyhow::Result<PayerAccount> {
        self.take("payer_account", BrokerCall::PayerAccount(payer))
            .await?;
        Ok(self
            .accounts
            .lock()
            .unwrap()
            .get(&payer)
            .cloned()
            .unwrap_or(PayerAccount {
                serve: true,
                reason: String::new(),
                left_micros: None,
            }))
    }

    async fn grant(&self, owner: Address) -> anyhow::Result<Option<SandboxGrant>> {
        self.take("grant", BrokerCall::Grant(owner)).await?;
        Ok(self
            .grants
            .lock()
            .unwrap()
            .get(&owner)
            .filter(|grant| grant.valid_until > chrono::Utc::now().timestamp())
            .cloned())
    }

    async fn relay_grant(
        &self,
        envelope: &SandboxEnvelope,
        body: Option<&str>,
        revoke: bool,
    ) -> anyhow::Result<(u16, String)> {
        self.take(
            "relay_grant",
            BrokerCall::RelayGrant {
                wallet: envelope.wallet_address,
                signed_message_b64: envelope.signed_message_b64.clone(),
                signature: envelope.wallet_signature.clone(),
                body: body.map(str::to_string),
                revoke,
            },
        )
        .await?;
        Ok(self.relay_answer.lock().unwrap().clone())
    }

    async fn relay_account(&self, envelope: &SandboxEnvelope) -> anyhow::Result<(u16, String)> {
        self.take(
            "relay_account",
            BrokerCall::RelayAccount {
                wallet: envelope.wallet_address,
                signed_message_b64: envelope.signed_message_b64.clone(),
                signature: envelope.wallet_signature.clone(),
            },
        )
        .await?;
        Ok(self.relay_answer.lock().unwrap().clone())
    }

    async fn offers(&self) -> anyhow::Result<Vec<Offer>> {
        self.answer("offers").await?;
        Ok(self.offers.lock().unwrap().clone())
    }
}

/// Knows [`PROVIDER_APP`], which signs as [`PROVIDER_SIGNER`], until told more.
pub struct MockProviders {
    pub issuers: Mutex<HashMap<String, SandboxServiceIdentity>>,
    pub statements: Mutex<HashMap<Address, Bytes>>,
    /// Whose statements this was asked for.
    pub asked: Mutex<Vec<Address>>,
    /// Providers whose containers cannot report now.
    pub no_reports: Mutex<HashSet<String>>,
    /// The listed offers [`ProviderDirectory::offers_now`] answers.
    pub offers: Mutex<Vec<Offer>>,
    /// How often [`ProviderDirectory::check_listed`] was asked for.
    pub looked: AtomicUsize,
    pub down: AtomicBool,
}

impl MockProviders {
    pub fn new() -> Arc<Self> {
        let provider = SandboxServiceIdentity {
            provider: PROVIDER_SIGNER,
            chain_id: 1,
            registry_address: Address::ZERO,
            app_id: PROVIDER_APP.into(),
            registered_at: 1_700_000_000,
            expires_at: i64::MAX,
        };
        Arc::new(Self {
            issuers: Mutex::new(HashMap::from([(PROVIDER_APP.to_string(), provider)])),
            statements: Default::default(),
            offers: Default::default(),
            asked: Default::default(),
            no_reports: Default::default(),
            looked: Default::default(),
            down: AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl ProviderDirectory for MockProviders {
    async fn issuer(&self, app_id: &str) -> anyhow::Result<SandboxServiceIdentity> {
        anyhow::ensure!(
            !self.down.load(Ordering::SeqCst),
            "provider discovery unavailable"
        );
        self.issuers
            .lock()
            .unwrap()
            .get(app_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no provider {app_id}"))
    }

    async fn attestor_tls_statement(&self, provider: Address) -> Result<Bytes, RelayError> {
        self.asked.lock().unwrap().push(provider);
        if self.down.load(Ordering::SeqCst) {
            return Err(RelayError::Unavailable);
        }
        self.statements
            .lock()
            .unwrap()
            .get(&provider)
            .cloned()
            .ok_or(RelayError::UnknownProvider)
    }

    async fn check_reports(&self, app_id: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.no_reports.lock().unwrap().contains(app_id),
            "provider {app_id} serves no statement"
        );
        self.issuer(app_id).await.map(drop)
    }

    async fn ready(&self) -> anyhow::Result<Vec<String>> {
        if self.down.load(Ordering::SeqCst) {
            return Err(away(anyhow::anyhow!("provider discovery unavailable")));
        }
        let silent = self.no_reports.lock().unwrap();
        let mut apps: Vec<String> = self.issuers.lock().unwrap().keys().cloned().collect();
        apps.retain(|app| !silent.contains(app));
        apps.sort();
        Ok(apps)
    }

    async fn check_listed(&self) {
        self.looked.fetch_add(1, Ordering::SeqCst);
    }

    async fn offers_now(&self) -> anyhow::Result<Vec<Offer>> {
        anyhow::ensure!(
            !self.down.load(Ordering::SeqCst),
            "provider discovery unavailable"
        );
        let silent = self.no_reports.lock().unwrap();
        let issuers = self.issuers.lock().unwrap();
        let offers = self
            .offers
            .lock()
            .unwrap()
            .clone()
            .into_iter()
            .filter(|offer| {
                offer.listed
                    && issuers.contains_key(&offer.app_id)
                    && !silent.contains(&offer.app_id)
            })
            .collect();
        Ok(offers)
    }
}

/// [`PROVIDER_APP`]'s entry in the broker's list: this image at this price.
pub fn offer(snapshot: &str, hourly_micros: i64) -> Vec<Offer> {
    vec![Offer {
        app_id: PROVIDER_APP.into(),
        url: "https://provider.test".into(),
        listed: true,
        signer: None,
        snapshots: vec![SnapshotOffer {
            name: snapshot.into(),
            image_hash: "sha256:b160".into(),
            hourly_micros: Some(hourly_micros),
            stopped_hourly_micros: Some(200),
        }],
    }]
}

pub fn account_way(broker: Arc<MockBroker>, providers: Arc<MockProviders>) -> AccountWay {
    AccountWay { broker, providers }
}
