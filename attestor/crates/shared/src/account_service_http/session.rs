use crate::account_service::{AccountError, AccountUser};
use alloy::primitives::{keccak256, Address};
use k256::ecdsa::{SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub(crate) struct Session {
    pub token: String,
    pub expires_at: i64,
}

struct SessionState {
    session: Option<Session>,
    held_until: Option<Instant>,
}

pub(crate) struct SessionStore {
    state: Mutex<SessionState>,
    pub(crate) signing: tokio::sync::Mutex<()>,
}

impl SessionStore {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(SessionState {
                session: None,
                held_until: None,
            }),
            signing: tokio::sync::Mutex::new(()),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut SessionState) -> T) -> T {
        let mut state = self.state.lock().unwrap();
        f(&mut state)
    }

    pub(crate) fn fresh(&self, now: i64, fresh_for: i64) -> Option<Session> {
        self.with(|state| {
            state
                .session
                .as_ref()
                .filter(|s| s.expires_at > now + fresh_for)
                .cloned()
        })
    }

    pub(crate) fn forget(&self, token: &str) {
        self.with(|state| {
            if state
                .session
                .as_ref()
                .is_some_and(|s| s.token == token)
            {
                state.session = None;
            }
        });
    }

    pub(crate) fn put(&self, session: Session) {
        self.with(|state| state.session = Some(session));
    }

    pub(crate) fn held(&self) -> bool {
        self.with(|state| state.held_until.is_some_and(|t| Instant::now() < t))
    }

    pub(crate) fn hold(&self, wait: Duration) {
        self.with(|state| state.held_until = Some(Instant::now() + wait));
    }
}

pub(crate) struct User {
    pub(crate) key: [u8; 32],
    pub(crate) address: Address,
    pub(crate) sessions: SessionStore,
}

impl User {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            address: address_of(&key),
            sessions: SessionStore::new(),
        }
    }
}

pub(crate) fn address_of(key: &[u8; 32]) -> Address {
    let verifying: VerifyingKey = *SigningKey::from_bytes(key.into())
        .unwrap()
        .verifying_key();
    let uncompressed = verifying.to_encoded_point(false);
    let hash = keccak256(&uncompressed.as_bytes()[1..]);
    let mut bytes = [0u8; 20];
    bytes.copy_from_slice(&hash[12..]);
    Address::from(bytes)
}

pub(crate) fn eip191(key: &[u8; 32], text: &str) -> String {
    let prefixed = format!("\x19Ethereum Signed Message:\n{}{}", text.len(), text);
    let digest = keccak256(prefixed.as_bytes()).0;
    let signing = SigningKey::from_bytes(key.into()).unwrap();
    let (signature, rec) = signing.sign_prehash_recoverable(&digest).unwrap();
    let mut bytes = signature.to_bytes().to_vec();
    bytes.push(rec.to_byte() + 27);
    format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

pub(crate) fn signin_message(
    domain: &str,
    address: Address,
    chain_id: u64,
    nonce: &str,
    unix: i64,
) -> String {
    let issued = chrono::DateTime::<chrono::Utc>::from_timestamp(unix, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default();
    format!(
        "{domain} wants you to sign in with your Ethereum account:\n{}\n\nSign in to 0G Account.\n\nURI: https://{domain}\nVersion: 1\nChain ID: {chain_id}\nNonce: {nonce}\nIssued At: {issued}",
        address.to_checksum(None)
    )
}

pub(crate) fn refused(op: &'static str, code: impl Into<String>) -> AccountError {
    AccountError::Refused {
        op,
        code: code.into(),
    }
}

pub(crate) fn unavailable(op: &'static str, why: &str) -> AccountError {
    AccountError::Unavailable {
        op,
        why: why.to_string(),
    }
}
