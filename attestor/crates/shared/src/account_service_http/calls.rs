use super::session::{eip191, refused, signin_message, unavailable, unix_now, Session};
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
    #[serde(default)]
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
    #[serde(default)]
    pub(crate) principal_id: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct IdAnswer {
    pub(crate) id: String,
}

#[derive(Deserialize)]
pub(crate) struct ServicesAnswer {
    #[serde(default)]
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
    #[serde(default)]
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
pub(crate) struct SponsorshipsAnswer {
    #[serde(default)]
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
    #[serde(default)]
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
    #[serde(default)]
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

pub(crate) fn error_code(body: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    value
        .get("error")?
        .get("code")?
        .as_str()
        .map(str::to_string)
}

pub(crate) fn classify(status: u16, body: &[u8], expected: u16, due_json: bool) -> Mapped {
    if status == expected {
        if !due_json || serde_json::from_slice::<serde_json::Value>(body).is_ok() {
            return Mapped::Ok(body.to_vec());
        }
        return Mapped::Unavailable("the answer cannot be read".into());
    }
    match status {
        200..=299 | 300..=399 | 429 | 500..=599 => {
            Mapped::Unavailable(format!("status {status}"))
        }
        401 => Mapped::Unauthorized(error_code(body)),
        409 => match error_code(body).as_deref() {
            Some("key_taken") => Mapped::KeyTaken,
            Some("already_sponsored") => Mapped::OtherCard,
            Some("idempotency_in_progress") => Mapped::InProgress,
            Some(other) => Mapped::Refused(other.to_string()),
            None => Mapped::Refused("http_409".into()),
        },
        _ => match error_code(body) {
            Some(code) => Mapped::Refused(code),
            None => Mapped::Refused(format!("http_{status}")),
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
    pub(crate) async fn raw(
        &self,
        url: &str,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        idem: Option<&str>,
        body: Option<&serde_json::Value>,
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
        let mut response = request.send().await.map_err(|e| Transport::of(&e))?;
        let status = response.status().as_u16();
        let date = response
            .headers()
            .get("date")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let limit = if path == "/v1/accounts" {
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
                    self.limits.call,
                )
                .await;
            let (status, bytes, _) = match raw {
                Ok(answer) => answer,
                Err(transport) => return Err(unavailable(op, transport.why())),
            };
            if email_flow && status == 429 {
                let code = error_code(&bytes).unwrap_or_else(|| "http_429".into());
                return Err(refused(op, code));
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
                    if resent {
                        self.users[user as usize]
                            .sessions
                            .hold(self.limits.signin_wait);
                        return Err(refused(op, code.unwrap_or_else(|| "http_401".into())));
                    }
                    resent = true;
                    self.users[user as usize].sessions.forget(&session.token);
                }
            }
        }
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
                    Mapped::Unauthorized(code) => {
                        Err(refused(OP, code.unwrap_or_else(|| "http_401".into())))
                    }
                    _ => Err(unavailable(OP, "status 409")),
                }
            }
            Mapped::Refused(code) => Err(refused(OP, code)),
            Mapped::Unavailable(why) => Err(unavailable(OP, &why)),
            Mapped::Unauthorized(code) => {
                Err(refused(OP, code.unwrap_or_else(|| "http_401".into())))
            }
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
                match self
                    .send(
                        AccountUser::Notices,
                        OP,
                        "POST",
                        &format!("/v1/me/invitations/{}/accept", invitation.id),
                        None,
                        None,
                        200,
                        false,
                    )
                    .await
                {
                    Ok(_) => Ok(account_id),
                    Err(AccountError::Refused { code, .. }) if code == "invitation_closed" => {
                        Ok(account_id)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(AccountError::Refused { code, .. }) if code == "already_member" => Ok(account_id),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn add_key(
        &self,
        key: &crate::account_service::NewKey,
    ) -> Result<crate::account_service::AddedKey, AccountError> {
        let _ = key;
        Err(unavailable("add_key", "the client does not do this yet"))
    }

    pub(crate) async fn extend_key(
        &self,
        key_id: &str,
        expires_at: i64,
    ) -> Result<(), AccountError> {
        let _ = (key_id, expires_at);
        Err(unavailable("extend_key", "the client does not do this yet"))
    }

    pub(crate) async fn revoke_key(&self, key_id: &str) -> Result<(), AccountError> {
        let _ = key_id;
        Err(unavailable("revoke_key", "the client does not do this yet"))
    }

    pub(crate) async fn cards(
        &self,
        account_id: &str,
    ) -> Result<Vec<crate::account_service::Card>, AccountError> {
        let _ = account_id;
        Err(unavailable("cards", "the client does not do this yet"))
    }

    pub(crate) async fn take_card(
        &self,
        account_id: &str,
        card_id: &str,
    ) -> Result<crate::account_service::Card, AccountError> {
        let _ = (account_id, card_id);
        Err(unavailable("take_card", "the client does not do this yet"))
    }

    pub(crate) async fn leave_card(
        &self,
        account_id: &str,
        card_id: &str,
    ) -> Result<(), AccountError> {
        let _ = (account_id, card_id);
        Err(unavailable("leave_card", "the client does not do this yet"))
    }

    pub(crate) async fn money(
        &self,
        account_id: &str,
        from: i64,
        to: i64,
    ) -> Result<crate::account_service::StorageMoney, AccountError> {
        let _ = (account_id, from, to);
        Err(unavailable("money", "the client does not do this yet"))
    }

    pub(crate) async fn standing(
        &self,
        private_key: &[u8; 32],
    ) -> Result<crate::account_service::Standing, AccountError> {
        let _ = private_key;
        Err(unavailable("standing", "the client does not do this yet"))
    }

    pub(crate) async fn send_notices_code(&self, address: &str) -> Result<(), AccountError> {
        let _ = address;
        Err(unavailable("send_notices_code", "the client does not do this yet"))
    }

    pub(crate) async fn bind_notices(&self, address: &str, code: &str) -> Result<(), AccountError> {
        let _ = (address, code);
        Err(unavailable("bind_notices", "the client does not do this yet"))
    }
}
