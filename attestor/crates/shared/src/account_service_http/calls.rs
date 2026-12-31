use super::session::{eip191, refused, signin_message, unavailable, unix_now, user_word, Session};
use super::Inner;
use crate::account_service::{AccountError, AccountUser};
use crate::types::SealId;
use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct NonceAnswer {
    pub(crate) nonce: String,
}

#[derive(Deserialize)]
pub(crate) struct VerifyAnswer {
    pub(crate) session: String,
    pub(crate) expires_at: i64,
}

#[derive(Deserialize)]
pub(crate) struct MeAnswer {
    #[serde(default)]
    pub(crate) email_bound: bool,
}

#[derive(Deserialize)]
pub(crate) struct AccountsAnswer {
    pub(crate) accounts: Vec<AccountEntry>,
}

#[derive(Deserialize)]
pub(crate) struct AccountEntry {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) role: String,
    #[serde(default)]
    pub(crate) name: String,
}

#[derive(Deserialize)]
pub(crate) struct IdAnswer {
    pub(crate) id: String,
}

#[derive(Deserialize)]
pub(crate) struct ServicesAnswer {
    pub(crate) services: Vec<ServiceEntry>,
}

#[derive(Deserialize)]
pub(crate) struct ServiceEntry {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
}

#[derive(Deserialize)]
pub(crate) struct KeysAnswer {
    pub(crate) keys: Vec<KeyEntry>,
}

#[derive(Deserialize)]
pub(crate) struct KeyEntry {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) address: String,
    #[serde(default)]
    pub(crate) principal_id: String,
    #[serde(default)]
    pub(crate) expires_at: i64,
}

#[derive(Deserialize)]
pub(crate) struct SponsorshipAnswer {
    #[serde(default)]
    pub(crate) sponsorship: Option<SponsorshipEntry>,
}

#[derive(Deserialize)]
pub(crate) struct MeInvitations {
    pub(crate) invitations: Vec<InvitationEntry>,
}

#[derive(Deserialize)]
pub(crate) struct InvitationEntry {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) account_id: String,
}

#[derive(Deserialize)]
pub(crate) struct SponsorshipsAnswer {
    pub(crate) sponsorships: Vec<SponsorshipEntry>,
}

#[derive(Deserialize)]
pub(crate) struct SponsorshipEntry {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) sponsor_id: String,
    #[serde(default)]
    pub(crate) beneficiary_id: String,
    #[serde(default)]
    pub(crate) products: Vec<String>,
    #[serde(default)]
    pub(crate) cap_micros: i64,
    #[serde(default)]
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) ends_at: i64,
    #[serde(default)]
    pub(crate) expires_at: i64,
}

#[derive(Deserialize)]
pub(crate) struct SpendAnswer {
    pub(crate) spend: Vec<SpendEntry>,
}

#[derive(Deserialize)]
pub(crate) struct SpendEntry {
    #[serde(default)]
    pub(crate) product: String,
    #[serde(default)]
    pub(crate) amount_micros: i64,
}

#[derive(Deserialize)]
pub(crate) struct BalancesAnswer {
    pub(crate) balances: Vec<BalanceEntry>,
}

#[derive(Deserialize)]
pub(crate) struct BalanceEntry {
    #[serde(default)]
    pub(crate) product: String,
    #[serde(default)]
    pub(crate) unpaid_since: i64,
    #[serde(default)]
    pub(crate) reclaim_at: i64,
}

pub(crate) fn key_message(account_id: &str, principal_id: &str, nonce: &str) -> String {
    format!("0G account key\naccount: {account_id}\nprincipal: {principal_id}\nnonce: {nonce}")
}

#[derive(serde::Serialize)]
struct RegisterKey {
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    name: String,
    nonce: String,
    principal_id: String,
    products: Vec<String>,
    signature: String,
    #[serde(rename = "type")]
    kind: String,
}

fn card_of(
    entry: &SponsorshipEntry,
    account_id: &str,
    now: i64,
) -> Option<crate::account_service::Card> {
    if entry.beneficiary_id != account_id || !entry.products.iter().any(|p| p == "storage") {
        return None;
    }
    let state = match entry.status.as_str() {
        "offered" => {
            if entry.expires_at != 0 && entry.expires_at <= now {
                crate::account_service::CardState::Over
            } else {
                crate::account_service::CardState::Offered
            }
        }
        "active" => crate::account_service::CardState::Active,
        "handing_back" => crate::account_service::CardState::HandingBack,
        _ => crate::account_service::CardState::Over,
    };
    Some(crate::account_service::Card {
        id: entry.id.clone(),
        sponsor_id: entry.sponsor_id.clone(),
        state,
        cap_micros: entry.cap_micros,
        ends_at: (entry.ends_at != 0).then_some(entry.ends_at),
        expires_at: (entry.expires_at != 0).then_some(entry.expires_at),
    })
}

pub(crate) enum Mapped {
    Ok(Vec<u8>),
    InProgress,
    KeyTaken,
    OtherCard,
    Unauthorized(Option<String>),
    Refused(String),
    Unavailable(String),
}

pub(crate) enum Transport {
    Timeout,
    Connect,
    Broke,
    Unread,
}

impl Transport {
    pub(crate) fn why(&self) -> &'static str {
        match self {
            Self::Timeout => "no answer in time",
            Self::Connect => "cannot be reached",
            Self::Broke => "the answer broke off",
            Self::Unread => "the answer cannot be read",
        }
    }

    pub(crate) fn of(error: &reqwest::Error) -> Self {
        if error.is_connect() {
            Self::Connect
        } else if error.is_timeout() {
            Self::Timeout
        } else if error.is_body() || error.is_decode() {
            Self::Broke
        } else {
            Self::Connect
        }
    }
}

pub(crate) fn refusal_code(body: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let code = value.get("error")?.get("code")?.as_str()?;
    let well_made = (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    well_made.then(|| code.to_string())
}

pub(crate) fn classify(status: u16, body: &[u8], expected: u16, due_json: bool) -> Mapped {
    if status == expected {
        if !due_json || serde_json::from_slice::<serde_json::Value>(body).is_ok() {
            return Mapped::Ok(body.to_vec());
        }
        return Mapped::Unavailable("the answer cannot be read".into());
    }
    let code = refusal_code(body);
    match status {
        401 => Mapped::Unauthorized(code),
        409 => match code.as_deref() {
            Some("key_taken") => Mapped::KeyTaken,
            Some("already_sponsored") => Mapped::OtherCard,
            Some("idempotency_in_progress") => Mapped::InProgress,
            Some(other) => Mapped::Refused(other.to_string()),
            None => Mapped::Unavailable("status 409".into()),
        },
        200..=299 | 300..=399 | 429 | 500..=599 => Mapped::Unavailable(format!("status {status}")),
        _ => match code {
            Some(code) => Mapped::Refused(code),
            None => Mapped::Unavailable(format!("status {status}")),
        },
    }
}

pub(crate) fn id_is_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

impl Inner {
    pub(crate) async fn touch(&self) {
        let (settings, call) = (&self.settings, self.limits.call);
        let ask = |url| self.raw(url, "GET", "/healthz", None, None, None, &[], call);
        let _ = tokio::join!(ask(&settings.account_url), ask(&settings.relayer));
    }

    pub(crate) async fn raw(
        &self,
        url: &str,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        idem: Option<&str>,
        body: Option<&serde_json::Value>,
        extra_headers: &[(&'static str, String)],
        timeout: std::time::Duration,
    ) -> Result<(u16, Vec<u8>, Option<String>), Transport> {
        let mut request = self
            .client
            .request(method.parse().unwrap(), format!("{url}{path}"))
            .timeout(timeout);
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        if let Some(key) = idem {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        for (name, value) in extra_headers {
            request = request.header(*name, value.as_str());
        }
        let mut response = request.send().await.map_err(|e| Transport::of(&e))?;
        let status = response.status().as_u16();
        let date = response
            .headers()
            .get("date")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let is_a_list = path == "/v1/accounts"
            || (path.starts_with("/v1/accounts/") && path.ends_with("/sponsorships"));
        let limit = if is_a_list {
            self.limits.list
        } else {
            self.limits.body
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| Transport::of(&e))? {
            bytes.extend_from_slice(&chunk);
            if bytes.len() > limit {
                return Err(Transport::Unread);
            }
        }
        Ok((status, bytes, date))
    }

    pub(crate) async fn send(
        &self,
        user: AccountUser,
        op: &'static str,
        method: &str,
        path: &str,
        idem: Option<String>,
        body: Option<serde_json::Value>,
        expected: u16,
        email_flow: bool,
    ) -> Result<Vec<u8>, AccountError> {
        let mut in_progress = 0u32;
        let mut resent = false;
        loop {
            let session = self.session_of(user, op).await?;
            let raw = self
                .raw(
                    &self.settings.account_url,
                    method,
                    path,
                    Some(&session.token),
                    idem.as_deref(),
                    body.as_ref(),
                    &[],
                    self.limits.call,
                )
                .await;
            let (status, bytes, _) = match raw {
                Ok(answer) => answer,
                Err(transport) => return Err(unavailable(op, transport.why())),
            };
            if email_flow && status == 429 {
                return match refusal_code(&bytes) {
                    Some(code) => Err(refused(op, code)),
                    None => Err(unavailable(op, "status 429")),
                };
            }
            let due_json = expected != 204 && expected != 202;
            match classify(status, &bytes, expected, due_json) {
                Mapped::Ok(answer) => return Ok(answer),
                Mapped::KeyTaken => return Err(AccountError::KeyTaken),
                Mapped::OtherCard => return Err(AccountError::OtherCard),
                Mapped::Refused(code) => return Err(refused(op, code)),
                Mapped::Unavailable(why) => return Err(unavailable(op, &why)),
                Mapped::InProgress => {
                    if in_progress >= self.limits.idempotency_tries {
                        return Err(unavailable(op, "status 409"));
                    }
                    in_progress += 1;
                    tokio::time::sleep(self.limits.idempotency_pause).await;
                }
                Mapped::Unauthorized(code) => {
                    if email_flow && code.as_deref() == Some("bad_code") {
                        return Err(refused(op, code.unwrap()));
                    }
                    if code.is_none() {
                        return Err(unavailable(op, "status 401"));
                    }
                    if resent {
                        self.users[user as usize]
                            .sessions
                            .hold(self.limits.signin_wait);
                        self.note_refused_session(user, op);
                        return Err(unavailable(op, "our own session is refused"));
                    }
                    resent = true;
                    self.users[user as usize].sessions.forget(&session.token);
                }
            }
        }
    }

    pub(crate) fn note_refused_session(&self, user: AccountUser, op: &'static str) {
        let now = std::time::Instant::now();
        let mut last = self.session_errors.lock().unwrap();
        let due = last[user as usize].map_or(true, |at| {
            now.saturating_duration_since(at) >= self.limits.session_error_pause
        });
        if !due {
            return;
        }
        last[user as usize] = Some(now);
        drop(last);
        tracing::error!(
            operation = op,
            user = user_word(user),
            "our own sign-in is refused twice"
        );
    }

    pub(crate) async fn session_of(
        &self,
        user: AccountUser,
        op: &'static str,
    ) -> Result<Session, AccountError> {
        let store = &self.users[user as usize].sessions;
        if let Some(session) = store.fresh(unix_now(), self.limits.session_fresh) {
            return Ok(session);
        }
        if store.held() {
            return Err(unavailable(op, "sign-in is held off"));
        }
        let _guard = store.signing.lock().await;
        if let Some(session) = store.fresh(unix_now(), self.limits.session_fresh) {
            return Ok(session);
        }
        if store.held() {
            return Err(unavailable(op, "sign-in is held off"));
        }
        match self.sign_in(user).await {
            Ok(session) => {
                store.put(session.clone());
                Ok(session)
            }
            Err(AccountError::Refused { .. }) => {
                store.hold(self.limits.signin_wait);
                self.note_refused_session(user, op);
                Err(unavailable(op, "our own sign-in is refused"))
            }
            Err(error) => {
                store.hold(self.limits.signin_wait);
                Err(error)
            }
        }
    }

    async fn sign_in(&self, user: AccountUser) -> Result<Session, AccountError> {
        const OP: &str = "sign_in";
        let account = &self.users[user as usize];
        let (status, bytes, _) = self
            .raw(
                &self.settings.account_url,
                "POST",
                "/v1/auth/wallet/nonce",
                None,
                None,
                None,
                &[],
                self.limits.call,
            )
            .await
            .map_err(|transport| unavailable(OP, transport.why()))?;
        match classify(status, &bytes, 200, true) {
            Mapped::Ok(answer) => {
                let nonce: NonceAnswer = serde_json::from_slice(&answer)
                    .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                let message = signin_message(
                    &self.settings.signin_domain,
                    account.address,
                    self.chain_id,
                    &nonce.nonce,
                    unix_now(),
                );
                let signature = eip191(&account.key, &message);
                let body = serde_json::json!({"message": message, "signature": signature});
                let (status, bytes, _) = self
                    .raw(
                        &self.settings.account_url,
                        "POST",
                        "/v1/auth/wallet/verify",
                        None,
                        None,
                        Some(&body),
                        &[],
                        self.limits.call,
                    )
                    .await
                    .map_err(|transport| unavailable(OP, transport.why()))?;
                match classify(status, &bytes, 200, true) {
                    Mapped::Ok(answer) => {
                        let verified: VerifyAnswer = serde_json::from_slice(&answer)
                            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                        Ok(Session {
                            token: verified.session,
                            expires_at: verified.expires_at,
                        })
                    }
                    Mapped::Refused(code) => Err(refused(OP, code)),
                    Mapped::Unavailable(why) => Err(unavailable(OP, &why)),
                    Mapped::Unauthorized(code) => match code {
                        Some(code) => Err(refused(OP, code)),
                        None => Err(unavailable(OP, "status 401")),
                    },
                    _ => Err(unavailable(OP, "status 409")),
                }
            }
            Mapped::Refused(code) => Err(refused(OP, code)),
            Mapped::Unavailable(why) => Err(unavailable(OP, &why)),
            Mapped::Unauthorized(code) => match code {
                Some(code) => Err(refused(OP, code)),
                None => Err(unavailable(OP, "status 401")),
            },
            _ => Err(unavailable(OP, "status 409")),
        }
    }

    pub(crate) async fn notices_ready(&self) -> Result<bool, AccountError> {
        const OP: &str = "notices_ready";
        let answer = self
            .send(
                AccountUser::Notices,
                OP,
                "GET",
                "/v1/me",
                None,
                None,
                200,
                false,
            )
            .await?;
        let me: MeAnswer = serde_json::from_slice(&answer)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        Ok(me.email_bound)
    }

    pub(crate) async fn open(&self, agent: SealId) -> Result<String, AccountError> {
        const OP: &str = "open";
        tokio::time::timeout(self.limits.step, self.open_steps(agent))
            .await
            .map_err(|_| unavailable(OP, "no answer in time"))?
    }

    async fn open_steps(&self, agent: SealId) -> Result<String, AccountError> {
        const OP: &str = "open";
        let name = crate::account_service::storage_account_name(agent);
        let list_answer = self
            .send(
                AccountUser::Owner,
                OP,
                "GET",
                "/v1/accounts",
                None,
                None,
                200,
                false,
            )
            .await?;
        let list: AccountsAnswer = serde_json::from_slice(&list_answer)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        let found = list
            .accounts
            .iter()
            .filter(|entry| {
                entry.kind == "org"
                    && entry.status == "active"
                    && entry.role == "owner"
                    && entry.name == name
            })
            .min_by(|a, b| a.id.cmp(&b.id));
        let account_id = match found {
            Some(entry) => entry.id.clone(),
            None => {
                if !self
                    .notices_bound
                    .load(std::sync::atomic::Ordering::Relaxed)
                {
                    if !self.notices_ready().await? {
                        return Err(refused(OP, "storage_not_ready"));
                    }
                    self.notices_bound
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let created = self
                    .send(
                        AccountUser::Owner,
                        OP,
                        "POST",
                        "/v1/orgs",
                        Some(format!("agentdna-org-{agent:#x}")),
                        Some(serde_json::json!({"name": name})),
                        201,
                        false,
                    )
                    .await?;
                let org: IdAnswer = serde_json::from_slice(&created)
                    .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                org.id
            }
        };
        if !id_is_uuid(&account_id) {
            return Err(unavailable(OP, "the answer cannot be read"));
        }
        let invitee = format!("{:#x}", self.users[AccountUser::Notices as usize].address);
        match self
            .send(
                AccountUser::Owner,
                OP,
                "POST",
                &format!("/v1/accounts/{account_id}/invitations"),
                Some(format!("agentdna-inv-{agent:#x}-{account_id}")),
                Some(serde_json::json!({
                    "invitee": invitee,
                    "invitee_kind": "wallet",
                    "role": "billing",
                })),
                201,
                false,
            )
            .await
        {
            Ok(invitation) => {
                let invitation: IdAnswer = serde_json::from_slice(&invitation)
                    .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                if !id_is_uuid(&invitation.id) {
                    return Err(unavailable(OP, "the answer cannot be read"));
                }
                self.accept_invitation(&invitation.id, &account_id).await
            }
            Err(AccountError::Refused { code, .. }) if code == "already_member" => Ok(account_id),
            Err(AccountError::Refused { code, .. }) if code == "already_invited" => {
                self.finish_open(&agent, &account_id).await
            }
            Err(error) => Err(error),
        }
    }

    async fn finish_open(&self, agent: &SealId, account_id: &str) -> Result<String, AccountError> {
        const OP: &str = "open";
        let list = self
            .send(
                AccountUser::Notices,
                OP,
                "GET",
                "/v1/me/invitations",
                None,
                None,
                200,
                false,
            )
            .await?;
        let list: MeInvitations = serde_json::from_slice(&list)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        if let Some(waiting) = list
            .invitations
            .iter()
            .find(|entry| entry.account_id == account_id)
        {
            if !id_is_uuid(&waiting.id) {
                return Err(unavailable(OP, "the answer cannot be read"));
            }
            return self.accept_invitation(&waiting.id, account_id).await;
        }
        let invitee = format!("{:#x}", self.users[AccountUser::Notices as usize].address);
        let invitation = match self
            .send(
                AccountUser::Owner,
                OP,
                "POST",
                &format!("/v1/accounts/{account_id}/invitations"),
                Some(format!("agentdna-inv-{agent:#x}-{account_id}-2")),
                Some(serde_json::json!({
                    "invitee": invitee,
                    "invitee_kind": "wallet",
                    "role": "billing",
                })),
                201,
                false,
            )
            .await
        {
            Ok(answer) => {
                let invitation: IdAnswer = serde_json::from_slice(&answer)
                    .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                invitation
            }
            Err(AccountError::Refused { code, .. }) if code == "already_invited" => {
                return Err(refused(OP, "already_invited"))
            }
            Err(error) => return Err(error),
        };
        if !id_is_uuid(&invitation.id) {
            return Err(unavailable(OP, "the answer cannot be read"));
        }
        self.accept_invitation(&invitation.id, account_id).await
    }

    async fn accept_invitation(
        &self,
        invitation_id: &str,
        account_id: &str,
    ) -> Result<String, AccountError> {
        const OP: &str = "open";
        match self
            .send(
                AccountUser::Notices,
                OP,
                "POST",
                &format!("/v1/me/invitations/{invitation_id}/accept"),
                None,
                None,
                200,
                false,
            )
            .await
        {
            Ok(_) => Ok(account_id.to_string()),
            Err(AccountError::Refused { code, .. }) if code == "invitation_closed" => {
                Ok(account_id.to_string())
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn add_key(
        &self,
        key: &crate::account_service::NewKey,
    ) -> Result<crate::account_service::AddedKey, AccountError> {
        const OP: &str = "add_key";
        tokio::time::timeout(self.limits.step, self.add_key_steps(key))
            .await
            .map_err(|_| unavailable(OP, "no answer in time"))?
    }

    async fn add_key_steps(
        &self,
        key: &crate::account_service::NewKey,
    ) -> Result<crate::account_service::AddedKey, AccountError> {
        const OP: &str = "add_key";
        if !id_is_uuid(&key.account_id) {
            return Err(refused(OP, "not_found"));
        }
        let (name, tail, puts, budget) = match key.role {
            crate::account_service::KeyRole::Own => (
                format!("agent {:#x}", key.holder),
                format!("{:#x}", key.holder),
                vec!["publish", "delete"],
                None,
            ),
            crate::account_service::KeyRole::Guest { month_micros, .. } => (
                format!("agent {:#x}", key.holder),
                format!("{:#x}", key.holder),
                vec!["publish", "delete", "upload"],
                Some(month_micros),
            ),
            crate::account_service::KeyRole::Cleaner => (
                "clean-up".to_string(),
                "clean-up".to_string(),
                vec!["publish", "upload", "read", "hot"],
                None,
            ),
        };
        let address = super::session::address_of(&key.private_key);
        let principal_id = self.principal_of(&key.account_id, &name, tail).await?;
        let mut calls: Vec<
            std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Vec<u8>, AccountError>> + Send + '_>,
            >,
        > = Vec::new();
        for what in puts {
            let path = format!("/v1/principals/{principal_id}/limits/storage/{what}");
            calls.push(Box::pin(async move {
                self.send(
                    AccountUser::Owner,
                    OP,
                    "PUT",
                    &path,
                    None,
                    Some(serde_json::json!({"value": 0})),
                    204,
                    false,
                )
                .await
            }));
        }
        if let Some(month_micros) = budget {
            let path = format!("/v1/principals/{principal_id}/budgets/month?product=storage");
            calls.push(Box::pin(async move {
                self.send(
                    AccountUser::Owner,
                    OP,
                    "PUT",
                    &path,
                    None,
                    Some(serde_json::json!({"amount_micros": month_micros})),
                    204,
                    false,
                )
                .await
            }));
        }
        futures::future::try_join_all(calls).await?;
        let nonce_answer = self
            .send(
                AccountUser::Owner,
                OP,
                "POST",
                "/v1/keys/nonce",
                None,
                None,
                200,
                false,
            )
            .await?;
        let nonce: NonceAnswer = serde_json::from_slice(&nonce_answer)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        let message = key_message(&key.account_id, &principal_id, &nonce.nonce);
        let signature = eip191(&key.private_key, &message);
        let register = RegisterKey {
            address: format!("{address:#x}"),
            expires_at: match key.role {
                crate::account_service::KeyRole::Guest { expires_at, .. } => Some(expires_at),
                crate::account_service::KeyRole::Own
                | crate::account_service::KeyRole::Cleaner => None,
            },
            name: name.clone(),
            nonce: nonce.nonce,
            principal_id: principal_id.clone(),
            products: vec!["storage".into()],
            signature,
            kind: "signed".into(),
        };
        let body = serde_json::to_value(&register)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        let own = matches!(key.role, crate::account_service::KeyRole::Own { .. });
        match self
            .send(
                AccountUser::Owner,
                OP,
                "POST",
                &format!("/v1/accounts/{}/keys", key.account_id),
                None,
                Some(body),
                201,
                false,
            )
            .await
        {
            Ok(answer) => {
                let entry: KeyEntry = serde_json::from_slice(&answer)
                    .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
                let added = crate::account_service::AddedKey {
                    key_id: entry.id.clone(),
                    principal_id: principal_id.clone(),
                    address,
                    expires_at: (entry.expires_at != 0).then_some(entry.expires_at),
                };
                if own {
                    let list = self.keys_of(&key.account_id).await?;
                    self.revoke_other_keys(&list, &principal_id, &entry.id, &address)
                        .await?;
                }
                Ok(added)
            }
            Err(AccountError::KeyTaken) => {
                let list = self.keys_of(&key.account_id).await?;
                let want = format!("{address:#x}");
                let found = list
                    .keys
                    .iter()
                    .find(|entry| {
                        entry.address.to_ascii_lowercase() == want
                            && entry.principal_id == principal_id
                    })
                    .ok_or(AccountError::KeyTaken)?;
                let added = crate::account_service::AddedKey {
                    key_id: found.id.clone(),
                    principal_id: found.principal_id.clone(),
                    address,
                    expires_at: (found.expires_at != 0).then_some(found.expires_at),
                };
                if own {
                    self.revoke_other_keys(&list, &principal_id, &found.id, &address)
                        .await?;
                }
                Ok(added)
            }
            Err(error) => Err(error),
        }
    }

    async fn keys_of(&self, account_id: &str) -> Result<KeysAnswer, AccountError> {
        const OP: &str = "add_key";
        let answer = self
            .send(
                AccountUser::Owner,
                OP,
                "GET",
                &format!("/v1/accounts/{account_id}/keys"),
                None,
                None,
                200,
                false,
            )
            .await?;
        serde_json::from_slice(&answer).map_err(|_| unavailable(OP, "the answer cannot be read"))
    }

    async fn revoke_other_keys(
        &self,
        list: &KeysAnswer,
        principal_id: &str,
        own_id: &str,
        own_address: &alloy::primitives::Address,
    ) -> Result<(), AccountError> {
        let own = format!("{own_address:#x}");
        let targets: Vec<String> = list
            .keys
            .iter()
            .filter(|entry| {
                entry.principal_id == principal_id
                    && entry.id != own_id
                    && entry.address.to_ascii_lowercase() != own
            })
            .map(|entry| entry.id.clone())
            .collect();
        futures::future::try_join_all(targets.iter().map(|id| self.revoke_one(id))).await?;
        Ok(())
    }

    async fn revoke_one(&self, key_id: &str) -> Result<(), AccountError> {
        const OP: &str = "add_key";
        match self.revoke_key(key_id).await {
            Ok(()) => Ok(()),
            Err(AccountError::Refused { code, .. }) if code == "not_found" => Ok(()),
            Err(AccountError::Unavailable { why, .. }) => Err(unavailable(OP, &why)),
            Err(_) => Err(unavailable(OP, "a key of this agent cannot be revoked")),
        }
    }

    async fn principal_of(
        &self,
        account_id: &str,
        name: &str,
        idem_tail: String,
    ) -> Result<String, AccountError> {
        const OP: &str = "add_key";
        let list = self
            .send(
                AccountUser::Owner,
                OP,
                "GET",
                &format!("/v1/accounts/{account_id}/services"),
                None,
                None,
                200,
                false,
            )
            .await?;
        let services: ServicesAnswer = serde_json::from_slice(&list)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        if let Some(found) = services.services.iter().find(|entry| entry.name == name) {
            if !id_is_uuid(&found.id) {
                return Err(unavailable(OP, "the answer cannot be read"));
            }
            return Ok(found.id.clone());
        }
        let created = self
            .send(
                AccountUser::Owner,
                OP,
                "POST",
                &format!("/v1/accounts/{account_id}/services"),
                Some(format!("agentdna-svc-{account_id}-{idem_tail}")),
                Some(serde_json::json!({"name": name})),
                201,
                false,
            )
            .await?;
        let service: IdAnswer = serde_json::from_slice(&created)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        if !id_is_uuid(&service.id) {
            return Err(unavailable(OP, "the answer cannot be read"));
        }
        Ok(service.id)
    }

    pub(crate) async fn extend_key(
        &self,
        key_id: &str,
        expires_at: i64,
    ) -> Result<(), AccountError> {
        const OP: &str = "extend_key";
        if !id_is_uuid(key_id) {
            return Err(refused(OP, "not_found"));
        }
        self.send(
            AccountUser::Owner,
            OP,
            "PATCH",
            &format!("/v1/keys/{key_id}"),
            None,
            Some(serde_json::json!({"expires_at": expires_at})),
            200,
            false,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn revoke_key(&self, key_id: &str) -> Result<(), AccountError> {
        const OP: &str = "revoke_key";
        if !id_is_uuid(key_id) {
            return Err(refused(OP, "not_found"));
        }
        self.send(
            AccountUser::Owner,
            OP,
            "DELETE",
            &format!("/v1/keys/{key_id}"),
            None,
            None,
            204,
            false,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn cards(
        &self,
        account_id: &str,
    ) -> Result<Vec<crate::account_service::Card>, AccountError> {
        const OP: &str = "cards";
        if !id_is_uuid(account_id) {
            return Err(refused(OP, "not_found"));
        }
        self.cards_of(account_id).await
    }

    async fn cards_of(
        &self,
        account_id: &str,
    ) -> Result<Vec<crate::account_service::Card>, AccountError> {
        const OP: &str = "cards";
        let answer = self
            .send(
                AccountUser::Owner,
                OP,
                "GET",
                &format!("/v1/accounts/{account_id}/sponsorships"),
                None,
                None,
                200,
                false,
            )
            .await?;
        let list: SponsorshipsAnswer = serde_json::from_slice(&answer)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        let now = unix_now();
        Ok(list
            .sponsorships
            .iter()
            .filter_map(|entry| card_of(entry, account_id, now))
            .collect())
    }

    pub(crate) async fn take_card(
        &self,
        account_id: &str,
        card_id: &str,
    ) -> Result<crate::account_service::Card, AccountError> {
        const OP: &str = "take_card";
        if !id_is_uuid(account_id) || !id_is_uuid(card_id) {
            return Err(refused(OP, "not_found"));
        }
        if let Some(card) = self
            .cards_of(account_id)
            .await?
            .iter()
            .find(|card| card.id == card_id)
            .cloned()
        {
            if card.state == crate::account_service::CardState::Active {
                return Ok(card);
            }
        } else {
            return Err(refused(OP, "not_found"));
        }
        match self
            .send(
                AccountUser::Owner,
                OP,
                "POST",
                &format!("/v1/sponsorships/{card_id}/accept"),
                None,
                None,
                200,
                false,
            )
            .await
        {
            Ok(answer) => self.card_from_answer(&answer, account_id, OP).await,
            Err(AccountError::Refused { code, .. }) if code == "sponsorship_state" => {
                match self
                    .cards_of(account_id)
                    .await?
                    .iter()
                    .find(|card| {
                        card.id == card_id
                            && card.state == crate::account_service::CardState::Active
                    })
                    .cloned()
                {
                    Some(card) => Ok(card),
                    None => Err(refused(OP, "sponsorship_state")),
                }
            }
            Err(error) => Err(error),
        }
    }

    async fn card_from_answer(
        &self,
        answer: &[u8],
        account_id: &str,
        op: &'static str,
    ) -> Result<crate::account_service::Card, AccountError> {
        let wrapper: SponsorshipAnswer = serde_json::from_slice(answer)
            .map_err(|_| unavailable(op, "the answer cannot be read"))?;
        let entry = wrapper
            .sponsorship
            .ok_or_else(|| unavailable(op, "the answer cannot be read"))?;
        card_of(&entry, account_id, unix_now())
            .ok_or_else(|| unavailable(op, "the answer cannot be read"))
    }

    pub(crate) async fn leave_card(
        &self,
        account_id: &str,
        card_id: &str,
    ) -> Result<(), AccountError> {
        const OP: &str = "leave_card";
        if !id_is_uuid(account_id) || !id_is_uuid(card_id) {
            return Err(refused(OP, "not_found"));
        }
        if let Some(card) = self
            .cards_of(account_id)
            .await?
            .iter()
            .find(|card| card.id == card_id)
            .cloned()
        {
            if card.state == crate::account_service::CardState::Over {
                return Ok(());
            }
        } else {
            return Err(refused(OP, "not_found"));
        }
        match self
            .send(
                AccountUser::Owner,
                OP,
                "POST",
                &format!("/v1/sponsorships/{card_id}/leave"),
                None,
                None,
                200,
                false,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(AccountError::Refused { code, .. }) if code == "sponsorship_state" => {
                match self.cards_of(account_id).await?.iter().find(|card| {
                    card.id == card_id && card.state == crate::account_service::CardState::Over
                }) {
                    Some(_) => Ok(()),
                    None => Err(refused(OP, "sponsorship_state")),
                }
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn money(
        &self,
        account_id: &str,
        from: i64,
        to: i64,
    ) -> Result<crate::account_service::StorageMoney, AccountError> {
        const OP: &str = "money";
        if !id_is_uuid(account_id) {
            return Err(refused(OP, "not_found"));
        }
        let user = AccountUser::Owner;
        let spend_path = format!("/v1/accounts/{account_id}/spend?from={from}&to={to}");
        let spend = self.send(user, OP, "GET", &spend_path, None, None, 200, false);
        let balance_path = format!("/v1/accounts/{account_id}/balance");
        let balance = self.send(user, OP, "GET", &balance_path, None, None, 200, false);
        let (spend, balance) = tokio::join!(spend, balance);
        let spend: SpendAnswer = serde_json::from_slice(&spend?)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        let balance: BalancesAnswer = serde_json::from_slice(&balance?)
            .map_err(|_| unavailable(OP, "the answer cannot be read"))?;
        let storage = balance
            .balances
            .iter()
            .find(|entry| entry.product == "storage");
        Ok(crate::account_service::StorageMoney {
            used_micros: spend
                .spend
                .iter()
                .filter(|entry| entry.product == "storage")
                .map(|entry| entry.amount_micros)
                .sum(),
            unpaid_since: storage
                .and_then(|entry| (entry.unpaid_since != 0).then_some(entry.unpaid_since)),
            kept_until: storage
                .and_then(|entry| (entry.reclaim_at != 0).then_some(entry.reclaim_at)),
        })
    }

    pub(crate) async fn send_notices_code(&self, address: &str) -> Result<(), AccountError> {
        const OP: &str = "send_notices_code";
        self.send(
            AccountUser::Notices,
            OP,
            "POST",
            "/v1/me/logins/email/start",
            None,
            Some(serde_json::json!({"address": address})),
            202,
            true,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn bind_notices(&self, address: &str, code: &str) -> Result<(), AccountError> {
        const OP: &str = "bind_notices";
        self.send(
            AccountUser::Notices,
            OP,
            "POST",
            "/v1/me/logins",
            None,
            Some(serde_json::json!({"kind": "email", "address": address, "code": code})),
            204,
            true,
        )
        .await?;
        self.notices_bound
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}
