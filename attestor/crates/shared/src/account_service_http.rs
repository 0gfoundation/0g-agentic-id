use crate::account_service::{
    account_user_material, AccountService, AccountUser, AddedKey, Card, Deletion, NewKey, Standing,
    StorageMoney,
};
use crate::config::{Config, StorageAccounts};
use crate::kms::KmsClient;
use crate::types::SealId;
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;

mod calls;
mod files;
mod session;
mod standing;
#[cfg(test)]
mod tests;

pub struct Limits {
    pub connect: Duration,
    pub call: Duration,
    pub step: Duration,
    pub body: usize,
    pub list: usize,
    pub idempotency_pause: Duration,
    pub idempotency_tries: u32,
    pub signin_wait: Duration,
    pub session_fresh: i64,
    pub session_error_pause: Duration,
    pub touched_every: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            call: Duration::from_secs(10),
            step: Duration::from_secs(30),
            body: 4 * 1024 * 1024,
            list: 32 * 1024 * 1024,
            idempotency_pause: Duration::from_millis(200),
            idempotency_tries: 10,
            signin_wait: Duration::from_secs(60),
            session_fresh: 3600,
            session_error_pause: Duration::from_secs(60),
            touched_every: Duration::from_secs(30),
        }
    }
}

pub struct HttpAccountService {
    inner: Inner,
}

struct Inner {
    client: reqwest::Client,
    settings: StorageAccounts,
    chain_id: u64,
    limits: Limits,
    users: [session::User; 2],
    notices_bound: std::sync::atomic::AtomicBool,
    session_errors: std::sync::Mutex<[Option<std::time::Instant>; 2]>,
}

impl HttpAccountService {
    pub fn new(
        settings: &StorageAccounts,
        chain_id: u64,
        owner_key: [u8; 32],
        notices_key: [u8; 32],
    ) -> anyhow::Result<Self> {
        let limits = Limits::default();
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(limits.connect)
            .http2_keep_alive_interval(Duration::from_secs(15))
            .http2_keep_alive_timeout(Duration::from_secs(5))
            .http2_keep_alive_while_idle(true)
            .build()?;
        let make = |key: [u8; 32]| session::User::new(key);
        Ok(Self {
            inner: Inner {
                client,
                settings: settings.clone(),
                chain_id,
                users: [make(owner_key), make(notices_key)],
                notices_bound: std::sync::atomic::AtomicBool::new(false),
                session_errors: std::sync::Mutex::new([None, None]),
                limits,
            },
        })
    }

    pub fn with_limits(mut self, limits: Limits) -> anyhow::Result<Self> {
        self.inner.limits = limits;
        Ok(self)
    }
}

pub async fn from_config(
    cfg: &Config,
    kms: &dyn KmsClient,
) -> anyhow::Result<Option<Arc<dyn AccountService>>> {
    let Some(settings) = &cfg.storage_accounts else {
        return Ok(None);
    };
    let owner = kms
        .derive(&account_user_material(
            AccountUser::Owner,
            cfg.chain_id,
            cfg.agentic_id_addr,
        ))
        .await?;
    let notices = kms
        .derive(&account_user_material(
            AccountUser::Notices,
            cfg.chain_id,
            cfg.agentic_id_addr,
        ))
        .await?;
    let service = HttpAccountService::new(settings, cfg.chain_id, owner, notices)?;
    Ok(Some(Arc::new(service)))
}

#[async_trait]
impl AccountService for HttpAccountService {
    async fn keep_ready(&self) {
        loop {
            self.inner.touch().await;
            tokio::time::sleep(self.inner.limits.touched_every).await;
        }
    }

    async fn open(&self, agent: SealId) -> Result<String, crate::account_service::AccountError> {
        self.inner.open(agent).await
    }

    async fn add_key(
        &self,
        key: &NewKey,
    ) -> Result<AddedKey, crate::account_service::AccountError> {
        self.inner.add_key(key).await
    }

    async fn extend_key(
        &self,
        key_id: &str,
        expires_at: i64,
    ) -> Result<(), crate::account_service::AccountError> {
        self.inner.extend_key(key_id, expires_at).await
    }

    async fn cards(
        &self,
        account_id: &str,
    ) -> Result<Vec<Card>, crate::account_service::AccountError> {
        self.inner.cards(account_id).await
    }

    async fn take_card(
        &self,
        account_id: &str,
        card_id: &str,
    ) -> Result<Card, crate::account_service::AccountError> {
        self.inner.take_card(account_id, card_id).await
    }

    async fn leave_card(
        &self,
        account_id: &str,
        card_id: &str,
    ) -> Result<(), crate::account_service::AccountError> {
        self.inner.leave_card(account_id, card_id).await
    }

    async fn money(
        &self,
        account_id: &str,
        from: i64,
        to: i64,
    ) -> Result<StorageMoney, crate::account_service::AccountError> {
        self.inner.money(account_id, from, to).await
    }

    async fn standing(
        &self,
        private_key: &[u8; 32],
    ) -> Result<Standing, crate::account_service::AccountError> {
        self.inner.standing(private_key).await
    }

    async fn delete_file(
        &self,
        private_key: &[u8; 32],
        hash: alloy::primitives::B256,
    ) -> Result<Deletion, crate::account_service::AccountError> {
        self.inner.delete_file(private_key, hash).await
    }

    async fn read_file(
        &self,
        private_key: &[u8; 32],
        hash: alloy::primitives::B256,
        most_bytes: u64,
    ) -> Result<
        Option<crate::account_service::StoredFile>,
        crate::account_service::AccountError,
    > {
        self.inner.read_file(private_key, hash, most_bytes).await
    }

    async fn notices_ready(&self) -> Result<bool, crate::account_service::AccountError> {
        self.inner.notices_ready().await
    }

    async fn send_notices_code(
        &self,
        address: &str,
    ) -> Result<(), crate::account_service::AccountError> {
        self.inner.send_notices_code(address).await
    }

    async fn bind_notices(
        &self,
        address: &str,
        code: &str,
    ) -> Result<(), crate::account_service::AccountError> {
        self.inner.bind_notices(address, code).await
    }
}
