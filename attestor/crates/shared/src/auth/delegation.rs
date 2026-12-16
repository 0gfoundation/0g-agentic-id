use super::operator::{Permission, OperatorDirective, OPERATOR_DOMAIN_V2};
use crate::crypto::recover_prehash_signer;
use crate::SealId;
use alloy::primitives::{keccak256, Address, B256, U256};
use alloy::sol_types::{Eip712Domain, SolStruct};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::str::FromStr;

pub const DELEGATION_DOMAIN_NAME: &str = "AgenticID.Delegation";
pub const DELEGATION_DOMAIN_VERSION: &str = "1";
pub const KIND_SESSION: &str = "session";
pub const KIND_OPERATOR: &str = "operator";
pub const SESSION_MAX_SECONDS: i64 = 604_800;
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
#[serde(deny_unknown_fields)]
pub struct DelegationWire {
    #[serde(deserialize_with = "strict_address")]
    pub owner: Address,
    #[serde(deserialize_with = "strict_address")]
    pub holder: Address,
    pub kind: String,
    #[serde(default)]
    pub agents: Vec<String>,
    pub permissions: Vec<String>,
    pub expires_at: i64,
    pub issued_at: i64,
    #[serde(deserialize_with = "strict_b256")]
    pub id: B256,
}

fn strict_hex<'de, D: serde::Deserializer<'de>, const N: usize>(
    d: D,
) -> Result<[u8; N], D::Error> {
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

impl DelegationWire {
    pub fn parse_strict(bytes: &[u8]) -> Result<Self, MalformedDelegation> {
        let wire: DelegationWire = serde_json::from_slice(bytes)
            .map_err(|e| MalformedDelegation(e.to_string()))?;
        for agent in &wire.agents {
            B256::from_str(agent).map_err(|e| {
                MalformedDelegation(format!("agents: {agent:?} is not a 32-byte hex: {e}"))
            })?;
        }
        if wire.expires_at < 0 || wire.issued_at <= 0 {
            return Err(MalformedDelegation("invalid timestamps".into()));
        }
        Ok(wire)
    }

    pub fn signing_hash(&self, chain_id: u64, contract: Address) -> anyhow::Result<B256> {
        let mut agents = Vec::with_capacity(self.agents.len());
        for agent in &self.agents {
            agents.push(B256::from_str(agent)?);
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
    SessionExpiresBeyondSevenDays,
    OwnerNotLiveOwner,
    SignerNotHolder,
    Expired,
    Revoked,
    MissingPermission,
}

impl DelegationRefusal {
    pub const ALL: [DelegationRefusal; 13] = [
        DelegationRefusal::MalformedRecord,
        DelegationRefusal::NotOwnerSigned,
        DelegationRefusal::HolderIsAgentSeal,
        DelegationRefusal::UnknownKind,
        DelegationRefusal::EmptyAgentsOperator,
        DelegationRefusal::AgentOutOfScope,
        DelegationRefusal::UnknownPermission,
        DelegationRefusal::SessionExpiresBeyondSevenDays,
        DelegationRefusal::OwnerNotLiveOwner,
        DelegationRefusal::SignerNotHolder,
        DelegationRefusal::Expired,
        DelegationRefusal::Revoked,
        DelegationRefusal::MissingPermission,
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
            DelegationRefusal::SessionExpiresBeyondSevenDays => "session_expires_beyond_seven_days",
            DelegationRefusal::OwnerNotLiveOwner => "owner_not_live_owner",
            DelegationRefusal::SignerNotHolder => "signer_not_holder",
            DelegationRefusal::Expired => "expired",
            DelegationRefusal::Revoked => "revoked",
            DelegationRefusal::MissingPermission => "missing_permission",
        }
    }
}

impl std::fmt::Display for DelegationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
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
    permission: &str,
    now: i64,
    is_revoked: impl Fn(B256) -> bool,
) -> Result<(), DelegationRefusal> {
    for agent in &record.agents {
        if B256::from_str(agent).is_err() {
            return Err(DelegationRefusal::MalformedRecord);
        }
    }
    if record.expires_at < 0 || record.issued_at <= 0 {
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
            .filter_map(|a| B256::from_str(a).ok())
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
    if record.kind == KIND_SESSION
        && (record.expires_at == 0
            || record.expires_at > record.issued_at + SESSION_MAX_SECONDS)
    {
        return Err(DelegationRefusal::SessionExpiresBeyondSevenDays);
    }
    if record.owner != live_owner {
        return Err(DelegationRefusal::OwnerNotLiveOwner);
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

pub fn from_operator_directive(
    directive: &OperatorDirective,
    message_bytes: &[u8],
) -> anyhow::Result<DelegationWire> {
    anyhow::ensure!(
        directive.domain == OPERATOR_DOMAIN_V2,
        "only a {OPERATOR_DOMAIN_V2} directive converts to a delegation record"
    );
    let holder = directive
        .operator
        .ok_or_else(|| anyhow::anyhow!("a revocation converts to no delegation record"))?;
    let permissions: Vec<String> = directive
        .effective_permissions()?
        .iter()
        .map(|p| p.as_str().to_string())
        .collect();
    Ok(DelegationWire {
        owner: directive.owner,
        holder,
        kind: KIND_OPERATOR.into(),
        agents: vec![format!("{:#x}", directive.seal_id)],
        permissions,
        expires_at: directive.expires_at,
        issued_at: directive.issued_at,
        id: keccak256(message_bytes),
    })
}

#[cfg(test)]
#[path = "delegation_tests.rs"]
mod tests;
