use super::operator::RuntimeAuthorizationError;
use crate::crypto::recover_prehash_signer;
use crate::{Deployment, SealId};
use alloy::primitives::{Address, B256, U256};
use alloy::sol_types::{Eip712Domain, SolStruct};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub const DELEGATION_DOMAIN_NAME: &str = "AgenticID.Delegation";
pub const DELEGATION_DOMAIN_VERSION: &str = "1";
pub const KIND_SESSION: &str = "session";
pub const KIND_OPERATOR: &str = "operator";
pub const SESSION_MAX_SECONDS: i64 = 604_800;
pub const ISSUED_AT_MAX_FUTURE_SECONDS: i64 = 300;
pub const DELEGATION_TIMESTAMP_MAX: i64 = 9_007_199_254_740_991;
pub const SESSION_PRESET: [Permission; 8] = [
    Permission::Status,
    Permission::Session,
    Permission::Logs,
    Permission::Settings,
    Permission::Credentials,
    Permission::Merge,
    Permission::Start,
    Permission::Stop,
];
pub const OPERATOR_ALLOWED: [Permission; 7] = [
    Permission::Start,
    Permission::Stop,
    Permission::Status,
    Permission::Session,
    Permission::Logs,
    Permission::Settings,
    Permission::Merge,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Start,
    Stop,
    Status,
    Session,
    Logs,
    Settings,
    Credentials,
    Merge,
}

impl Permission {
    pub const ALL: [Permission; 8] = [
        Permission::Start,
        Permission::Stop,
        Permission::Status,
        Permission::Session,
        Permission::Logs,
        Permission::Settings,
        Permission::Credentials,
        Permission::Merge,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Start => "start",
            Permission::Stop => "stop",
            Permission::Status => "status",
            Permission::Session => "session",
            Permission::Logs => "logs",
            Permission::Settings => "settings",
            Permission::Credentials => "credentials",
            Permission::Merge => "merge",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }
}

impl std::fmt::Display for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub mod route {
    use super::Permission;

    pub const START: Permission = Permission::Start;
    pub const STOP: Permission = Permission::Stop;
    pub const DEPLOYMENTS: Permission = Permission::Status;
    pub const SETTINGS: Permission = Permission::Settings;
    pub const CREDENTIALS: Permission = Permission::Credentials;
    pub const CREDENTIALS_PENDING: Permission = Permission::Credentials;

    pub const TABLE: [(&str, Permission); 11] = [
        ("POST /start", START),
        ("POST /stop", STOP),
        ("GET /delegations", DEPLOYMENTS),
        ("GET /settings", SETTINGS),
        ("POST /settings", SETTINGS),
        ("GET /storage/account", SETTINGS),
        ("POST /storage/account", SETTINGS),
        ("POST /storage/account/accept", SETTINGS),
        ("GET /credentials", CREDENTIALS),
        ("POST /credentials", CREDENTIALS),
        ("GET /credentials/pending", CREDENTIALS_PENDING),
    ];
}

#[derive(Clone, Debug)]
pub struct DelegatedSigner {
    pub holder: Address,
    pub via_record: bool,
}

fn delegation_denied(refusal: DelegationRefusal, scope: &str) -> RuntimeAuthorizationError {
    RuntimeAuthorizationError::Denied(anyhow::anyhow!("{scope}: {refusal}"))
}

pub async fn authorize_record(
    delegations: &dyn super::delegation_store::DelegationRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    owner: Address,
    owner_since: i64,
    signer: Address,
    permission: Permission,
    presented: Option<&PresentedDelegation>,
    now: i64,
) -> Result<DelegatedSigner, RuntimeAuthorizationError> {
    async {
        let presented = presented.ok_or_else(|| {
            RuntimeAuthorizationError::Denied(anyhow::anyhow!(
                "signer is not the current owner of this agent"
            ))
        })?;
        let record = &presented.record;
        verify_delegation_signature(record, &presented.signature, chain_id, contract)
            .map_err(|r| delegation_denied(r, "delegation"))?;
        check_delegation_pre_store(
            record,
            signer,
            d.seal_id,
            d.agent_seal_addr,
            owner,
            permission.as_str(),
            now,
        )
        .map_err(|r| delegation_denied(r, "delegation"))?;
        let revoked = delegations
            .is_revoked(record.owner, &record.kind, record.issued_at, record.id)
            .await
            .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
        check_delegation_after_owner_since(
            record,
            signer,
            owner_since,
            permission.as_str(),
            now,
            |id| id == record.id && revoked,
        )
        .map_err(|r| delegation_denied(r, "delegation"))?;
        match delegations
            .record_seen(record, &presented.signature, chrono::Utc::now())
            .await
            .map_err(RuntimeAuthorizationError::StoreUnavailable)?
        {
            super::delegation_store::RecordInsert::Capped => {
                return Err(RuntimeAuthorizationError::TooManyRecords.into());
            }
            _ => {}
        }
        Ok(DelegatedSigner {
            holder: record.holder,
            via_record: true,
        })
    }
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

alloy::sol! {
    struct Delegation {
        address owner;
        address holder;
        string kind;
        bytes32[] agents;
        string[] permissions;
        uint64 expiresAt;
        uint64 issuedAt;
        bytes32 id;
    }
}

pub fn delegation_domain(chain_id: u64, contract: Address) -> Eip712Domain {
    Eip712Domain::new(
        Some(Cow::Borrowed(DELEGATION_DOMAIN_NAME)),
        Some(Cow::Borrowed(DELEGATION_DOMAIN_VERSION)),
        Some(U256::from(chain_id)),
        Some(contract),
        None,
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresentedDelegation {
    pub record: DelegationWire,
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

mod hex_bytes {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(value)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        hex::decode(text.trim_start_matches("0x"))
            .map_err(|_| serde::de::Error::custom("expected hex"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DelegationWire {
    #[serde(deserialize_with = "strict_address")]
    pub owner: Address,
    #[serde(deserialize_with = "strict_address")]
    pub holder: Address,
    pub kind: String,
    pub agents: Vec<String>,
    pub permissions: Vec<String>,
    pub expires_at: i64,
    pub issued_at: i64,
    #[serde(deserialize_with = "strict_b256")]
    pub id: B256,
}

fn strict_hex<'de, D: serde::Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
    use serde::de::Error;
    let text = String::deserialize(d)?;
    let digits = text
        .strip_prefix("0x")
        .filter(|digits| digits.len() == N * 2)
        .ok_or_else(|| D::Error::custom(format!("expected \"0x\" followed by {N} bytes of hex")))?;
    let mut out = [0u8; N];
    hex::decode_to_slice(digits, &mut out).map_err(|_| D::Error::custom("invalid hex"))?;
    Ok(out)
}

fn strict_address<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Address, D::Error> {
    Ok(Address::from(strict_hex::<D, 20>(d)?))
}

fn strict_b256<'de, D: serde::Deserializer<'de>>(d: D) -> Result<B256, D::Error> {
    Ok(B256::from(strict_hex::<D, 32>(d)?))
}

#[derive(Debug, thiserror::Error)]
#[error("delegation record: {0}")]
pub struct MalformedDelegation(pub String);

fn strict_seal_id(value: &str) -> Option<B256> {
    let digits = value
        .strip_prefix("0x")
        .filter(|digits| digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let mut out = [0u8; 32];
    hex::decode_to_slice(digits, &mut out).ok()?;
    Some(B256::from(out))
}

pub const MAX_RECORD_AGENTS: usize = 64;
pub const MAX_RECORD_BYTES: usize = 8 * 1024;

fn repeated_key(bytes: &[u8]) -> Option<String> {
    let mut depth: i64 = 0;
    let mut i = 0;
    let mut keys: Vec<String> = Vec::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() {
                    if bytes[j] == b'\\' {
                        j += 2;
                        continue;
                    }
                    if bytes[j] == b'"' {
                        break;
                    }
                    j += 1;
                }
                let mut k = j + 1;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b':' && depth == 1 {
                    let key = String::from_utf8_lossy(&bytes[start..j]).into_owned();
                    if keys.contains(&key) {
                        return Some(key);
                    }
                    keys.push(key);
                }
                i = j;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

impl DelegationWire {
    pub fn parse_strict(bytes: &[u8]) -> Result<Self, MalformedDelegation> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(MalformedDelegation(format!(
                "a record is at most 8 KiB, got {} bytes",
                bytes.len()
            )));
        }
        if bytes
            .iter()
            .find(|b| !matches!(*b, b' ' | b'\t' | b'\n' | b'\r'))
            .is_none_or(|b| *b != b'{')
        {
            return Err(MalformedDelegation(
                "a record is a JSON object, not any other JSON value".into(),
            ));
        }
        if let Some(key) = repeated_key(bytes) {
            return Err(MalformedDelegation(format!(
                "the key {key:?} appears more than once"
            )));
        }
        let wire: DelegationWire =
            serde_json::from_slice(bytes).map_err(|e| MalformedDelegation(e.to_string()))?;
        if wire.agents.len() > MAX_RECORD_AGENTS {
            return Err(MalformedDelegation(format!(
                "agents: a record lists at most {MAX_RECORD_AGENTS}, got {}",
                wire.agents.len()
            )));
        }
        let mut seen: std::collections::HashSet<B256> =
            std::collections::HashSet::with_capacity(wire.agents.len());
        for agent in &wire.agents {
            let Some(id) = strict_seal_id(agent) else {
                return Err(MalformedDelegation(format!(
                    "agents: {agent:?} is not \"0x\" followed by 32 bytes of hex"
                )));
            };
            if !seen.insert(id) {
                return Err(MalformedDelegation(format!(
                    "agents: {agent:?} is listed more than once"
                )));
            }
        }
        if wire.expires_at < 0
            || wire.issued_at <= 0
            || wire.expires_at > DELEGATION_TIMESTAMP_MAX
            || wire.issued_at > DELEGATION_TIMESTAMP_MAX
        {
            return Err(MalformedDelegation("invalid timestamps".into()));
        }
        Ok(wire)
    }

    pub fn signing_hash(&self, chain_id: u64, contract: Address) -> anyhow::Result<B256> {
        let mut agents = Vec::with_capacity(self.agents.len());
        for agent in &self.agents {
            agents.push(
                strict_seal_id(agent)
                    .ok_or_else(|| anyhow::anyhow!("agents: {agent:?} is not a 32-byte hex"))?,
            );
        }
        let record = Delegation {
            owner: self.owner,
            holder: self.holder,
            kind: self.kind.clone(),
            agents,
            permissions: self.permissions.clone(),
            expiresAt: self.expires_at.max(0) as u64,
            issuedAt: self.issued_at.max(0) as u64,
            id: self.id,
        };
        Ok(record.eip712_signing_hash(&delegation_domain(chain_id, contract)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegationRefusal {
    MalformedRecord,
    NotOwnerSigned,
    HolderIsAgentSeal,
    UnknownKind,
    EmptyAgentsOperator,
    AgentOutOfScope,
    UnknownPermission,
    OutsideSessionPreset,
    OutsideOperatorSet,
    SessionExpiresBeyondSevenDays,
    IssuedInFuture,
    OwnerNotLiveOwner,
    IssuedBeforeOwner,
    SignerNotHolder,
    Expired,
    Revoked,
    MissingPermission,
    SessionRecordRequired,
}

impl DelegationRefusal {
    pub const ALL: [DelegationRefusal; 18] = [
        DelegationRefusal::MalformedRecord,
        DelegationRefusal::NotOwnerSigned,
        DelegationRefusal::HolderIsAgentSeal,
        DelegationRefusal::UnknownKind,
        DelegationRefusal::EmptyAgentsOperator,
        DelegationRefusal::AgentOutOfScope,
        DelegationRefusal::UnknownPermission,
        DelegationRefusal::OutsideSessionPreset,
        DelegationRefusal::OutsideOperatorSet,
        DelegationRefusal::SessionExpiresBeyondSevenDays,
        DelegationRefusal::IssuedInFuture,
        DelegationRefusal::OwnerNotLiveOwner,
        DelegationRefusal::IssuedBeforeOwner,
        DelegationRefusal::SignerNotHolder,
        DelegationRefusal::Expired,
        DelegationRefusal::Revoked,
        DelegationRefusal::MissingPermission,
        DelegationRefusal::SessionRecordRequired,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DelegationRefusal::MalformedRecord => "malformed_record",
            DelegationRefusal::NotOwnerSigned => "not_owner_signed",
            DelegationRefusal::HolderIsAgentSeal => "holder_is_agent_seal",
            DelegationRefusal::UnknownKind => "unknown_kind",
            DelegationRefusal::EmptyAgentsOperator => "empty_agents_operator",
            DelegationRefusal::AgentOutOfScope => "agent_out_of_scope",
            DelegationRefusal::UnknownPermission => "unknown_permission",
            DelegationRefusal::OutsideSessionPreset => "outside_session_preset",
            DelegationRefusal::OutsideOperatorSet => "outside_operator_set",
            DelegationRefusal::SessionExpiresBeyondSevenDays => "session_expires_beyond_seven_days",
            DelegationRefusal::IssuedInFuture => "issued_in_future",
            DelegationRefusal::OwnerNotLiveOwner => "owner_not_live_owner",
            DelegationRefusal::IssuedBeforeOwner => "issued_before_owner",
            DelegationRefusal::SignerNotHolder => "signer_not_holder",
            DelegationRefusal::Expired => "expired",
            DelegationRefusal::Revoked => "revoked",
            DelegationRefusal::MissingPermission => "missing_permission",
            DelegationRefusal::SessionRecordRequired => "session_record_required",
        }
    }
}

impl std::fmt::Display for DelegationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn parse_delegation_signature(text: &str) -> Result<Vec<u8>, MalformedDelegation> {
    let Some(hex_digits) = text.strip_prefix("0x") else {
        return Err(MalformedDelegation(
            "a delegation signature is \"0x\" followed by 130 hex digits".into(),
        ));
    };
    if hex_digits.len() != 130
        || hex_digits
            .bytes()
            .any(|b| !b.is_ascii_hexdigit())
    {
        return Err(MalformedDelegation(
            "a delegation signature is \"0x\" followed by 130 hex digits".into(),
        ));
    }
    let bytes = hex::decode(hex_digits).map_err(|_| MalformedDelegation("signature must be hex".into()))?;
    match bytes[64] {
        0 | 1 | 27 | 28 => Ok(bytes),
        v => Err(MalformedDelegation(format!(
            "the recovery byte is 27, 28, 0 or 1, got {v}"
        ))),
    }
}

pub fn verify_delegation_signature(
    record: &DelegationWire,
    signature: &[u8],
    chain_id: u64,
    contract: Address,
) -> Result<(), DelegationRefusal> {
    for agent in &record.agents {
        if strict_seal_id(agent).is_none() {
            return Err(DelegationRefusal::MalformedRecord);
        }
    }
    if record.expires_at < 0
        || record.issued_at <= 0
        || record.expires_at > DELEGATION_TIMESTAMP_MAX
        || record.issued_at > DELEGATION_TIMESTAMP_MAX
    {
        return Err(DelegationRefusal::MalformedRecord);
    }
    let digest = record
        .signing_hash(chain_id, contract)
        .map_err(|_| DelegationRefusal::MalformedRecord)?;
    let digest_bytes: [u8; 32] = digest.0;
    let recovered = recover_prehash_signer(&digest_bytes, signature)
        .map_err(|_| DelegationRefusal::NotOwnerSigned)?;
    if recovered != record.owner {
        return Err(DelegationRefusal::NotOwnerSigned);
    }
    Ok(())
}

pub fn check_delegation_pre_store(
    record: &DelegationWire,
    signer: Address,
    agent_seal_id: SealId,
    agent_seal_addr: Address,
    live_owner: Address,
    permission: &str,
    now: i64,
) -> Result<(), DelegationRefusal> {
    if record.holder == agent_seal_addr {
        return Err(DelegationRefusal::HolderIsAgentSeal);
    }
    if record.kind != KIND_SESSION && record.kind != KIND_OPERATOR {
        return Err(DelegationRefusal::UnknownKind);
    }
    if record.kind == KIND_OPERATOR && record.agents.is_empty() {
        return Err(DelegationRefusal::EmptyAgentsOperator);
    }
    if !record.agents.is_empty() {
        let in_scope = record
            .agents
            .iter()
            .filter_map(|a| strict_seal_id(a))
            .any(|a| a == agent_seal_id);
        if !in_scope {
            return Err(DelegationRefusal::AgentOutOfScope);
        }
    }
    if !record
        .permissions
        .iter()
        .all(|p| Permission::from_name(p).is_some())
        || Permission::from_name(permission).is_none()
    {
        return Err(DelegationRefusal::UnknownPermission);
    }
    if record.kind == KIND_SESSION {
        let preset: std::collections::BTreeSet<String> = SESSION_PRESET
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        if !record.permissions.iter().all(|p| preset.contains(p)) {
            return Err(DelegationRefusal::OutsideSessionPreset);
        }
    }
    if record.kind == KIND_OPERATOR {
        let allowed: std::collections::BTreeSet<String> = OPERATOR_ALLOWED
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        if !record.permissions.iter().all(|p| allowed.contains(p)) {
            return Err(DelegationRefusal::OutsideOperatorSet);
        }
    }
    if record.kind == KIND_SESSION
        && (record.expires_at == 0
            || record
                .issued_at
                .checked_add(SESSION_MAX_SECONDS)
                .is_none_or(|limit| record.expires_at > limit))
    {
        return Err(DelegationRefusal::SessionExpiresBeyondSevenDays);
    }
    if record.issued_at > now.saturating_add(ISSUED_AT_MAX_FUTURE_SECONDS) {
        return Err(DelegationRefusal::IssuedInFuture);
    }
    if record.owner != live_owner {
        return Err(DelegationRefusal::OwnerNotLiveOwner);
    }
    Ok(())
}

pub fn check_delegation_after_owner_since(
    record: &DelegationWire,
    signer: Address,
    owner_since: i64,
    permission: &str,
    now: i64,
    is_revoked: impl Fn(B256) -> bool,
) -> Result<(), DelegationRefusal> {
    if owner_since > 0 && record.issued_at < owner_since {
        return Err(DelegationRefusal::IssuedBeforeOwner);
    }
    if signer != record.holder {
        return Err(DelegationRefusal::SignerNotHolder);
    }
    if record.expires_at != 0 && record.expires_at <= now {
        return Err(DelegationRefusal::Expired);
    }
    if is_revoked(record.id) {
        return Err(DelegationRefusal::Revoked);
    }
    if !record.permissions.iter().any(|p| p == permission) {
        return Err(DelegationRefusal::MissingPermission);
    }
    Ok(())
}

pub fn check_delegation_record_rules(
    record: &DelegationWire,
    signer: alloy::primitives::Address,
    permission: &str,
    now: i64,
) -> Result<(), DelegationRefusal> {
    if record.kind != KIND_SESSION && record.kind != KIND_OPERATOR {
        return Err(DelegationRefusal::UnknownKind);
    }
    if record.kind == KIND_OPERATOR && record.agents.is_empty() {
        return Err(DelegationRefusal::EmptyAgentsOperator);
    }
    if !record
        .permissions
        .iter()
        .all(|p| Permission::from_name(p).is_some())
        || Permission::from_name(permission).is_none()
    {
        return Err(DelegationRefusal::UnknownPermission);
    }
    if record.kind == KIND_SESSION {
        let preset: std::collections::BTreeSet<String> = SESSION_PRESET
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        if !record.permissions.iter().all(|p| preset.contains(p)) {
            return Err(DelegationRefusal::OutsideSessionPreset);
        }
        if record.expires_at == 0
            || record
                .issued_at
                .checked_add(SESSION_MAX_SECONDS)
                .is_none_or(|limit| record.expires_at > limit)
        {
            return Err(DelegationRefusal::SessionExpiresBeyondSevenDays);
        }
    }
    if record.kind == KIND_OPERATOR {
        let allowed: std::collections::BTreeSet<String> = OPERATOR_ALLOWED
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        if !record.permissions.iter().all(|p| allowed.contains(p)) {
            return Err(DelegationRefusal::OutsideOperatorSet);
        }
    }
    if record.issued_at > now.saturating_add(ISSUED_AT_MAX_FUTURE_SECONDS) {
        return Err(DelegationRefusal::IssuedInFuture);
    }
    if signer != record.holder {
        return Err(DelegationRefusal::SignerNotHolder);
    }
    if record.expires_at != 0 && record.expires_at <= now {
        return Err(DelegationRefusal::Expired);
    }
    Ok(())
}

pub fn check_route_permission(
    record: &DelegationWire,
    permission: &str,
) -> Result<(), DelegationRefusal> {
    if !record.permissions.iter().any(|p| p == permission) {
        return Err(DelegationRefusal::MissingPermission);
    }
    Ok(())
}

pub fn check_delegation_rules(
    record: &DelegationWire,
    signer: Address,
    agent_seal_id: SealId,
    agent_seal_addr: Address,
    live_owner: Address,
    owner_since: i64,
    permission: &str,
    now: i64,
    is_revoked: impl Fn(B256) -> bool,
) -> Result<(), DelegationRefusal> {
    check_delegation_pre_store(
        record,
        signer,
        agent_seal_id,
        agent_seal_addr,
        live_owner,
        permission,
        now,
    )?;
    check_delegation_after_owner_since(record, signer, owner_since, permission, now, is_revoked)
}

pub fn check_registration_rules(record: &DelegationWire, now: i64) -> Result<(), DelegationRefusal> {
    if record.agents.len() > 64 || record.agents.iter().collect::<std::collections::BTreeSet<_>>().len() != record.agents.len() {
        return Err(DelegationRefusal::MalformedRecord);
    }
    if record.kind != KIND_SESSION && record.kind != KIND_OPERATOR {
        return Err(DelegationRefusal::UnknownKind);
    }
    if record.kind == KIND_OPERATOR && record.agents.is_empty() {
        return Err(DelegationRefusal::EmptyAgentsOperator);
    }
    if !record
        .permissions
        .iter()
        .all(|p| Permission::from_name(p).is_some())
    {
        return Err(DelegationRefusal::UnknownPermission);
    }
    if record.kind == KIND_SESSION {
        let preset: std::collections::BTreeSet<String> = SESSION_PRESET
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        if !record.permissions.iter().all(|p| preset.contains(p)) {
            return Err(DelegationRefusal::OutsideSessionPreset);
        }
    }
    if record.kind == KIND_OPERATOR {
        let allowed: std::collections::BTreeSet<String> = OPERATOR_ALLOWED
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        if !record.permissions.iter().all(|p| allowed.contains(p)) {
            return Err(DelegationRefusal::OutsideOperatorSet);
        }
    }
    if record.kind == KIND_SESSION
        && (record.expires_at == 0
            || record
                .issued_at
                .checked_add(SESSION_MAX_SECONDS)
                .is_none_or(|limit| record.expires_at > limit))
    {
        return Err(DelegationRefusal::SessionExpiresBeyondSevenDays);
    }
    if record.issued_at > now.saturating_add(ISSUED_AT_MAX_FUTURE_SECONDS) {
        return Err(DelegationRefusal::IssuedInFuture);
    }
    if record.expires_at != 0 && record.expires_at <= now {
        return Err(DelegationRefusal::Expired);
    }
    Ok(())
}

pub fn check_delegation(
    record: &DelegationWire,
    signature: &[u8],
    chain_id: u64,
    contract: Address,
    signer: Address,
    agent_seal_id: SealId,
    agent_seal_addr: Address,
    live_owner: Address,
    owner_since: i64,
    permission: &str,
    now: i64,
    is_revoked: impl Fn(B256) -> bool,
) -> Result<(), DelegationRefusal> {
    verify_delegation_signature(record, signature, chain_id, contract)?;
    check_delegation_rules(
        record,
        signer,
        agent_seal_id,
        agent_seal_addr,
        live_owner,
        owner_since,
        permission,
        now,
        is_revoked,
    )
}

#[cfg(test)]
#[path = "delegation_tests.rs"]
mod tests;
