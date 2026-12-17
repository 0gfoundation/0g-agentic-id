//! Owner-signed, agent-scoped delegation. The owner signs one grant naming
//! an operator wallet and the permissions it holds; every owner-signed check
//! the attestor makes also accepts that operator for the permissions listed.
//! The operator controls and funds its own sandbox; NFT ownership and
//! container key proofs are unchanged.

use super::delegation::{
    check_delegation_rules, from_operator_directive, verify_delegation_signature,
    DelegationRefusal, PresentedDelegation, KIND_SESSION,
};
use super::delegation_store::DelegationRepo;
use super::Canonical;
use crate::{
    sandbox::verify_envelope, ChainClient, Config, CryptoModule, Deployment, DeploymentRepo,
    SandboxEnvelope, SealId, StageStatus,
};
use alloy::primitives::{keccak256, Address, Bytes, B256};
use alloy::sol_types::SolValue;
use base64::Engine;
use futures::StreamExt;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

pub const OPERATOR_DOMAIN_V1: &str = "AgenticID.Operator.v1";
pub const OPERATOR_DOMAIN_V2: &str = "AgenticID.Operator.v2";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Start,
    Stop,
    Recreate,
    Retry,
    Status,
    Session,
    Logs,
    Settings,
    Credentials,
    Merge,
}

impl Permission {
    pub const ALL: [Permission; 10] = [
        Permission::Start,
        Permission::Stop,
        Permission::Recreate,
        Permission::Retry,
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
            Permission::Recreate => "recreate",
            Permission::Retry => "retry",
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
    pub const RESET: Permission = Permission::Recreate;
    pub const RETRY: Permission = Permission::Retry;
    pub const DEPLOYMENTS: Permission = Permission::Status;
    pub const SETTINGS: Permission = Permission::Settings;
    pub const CREDENTIALS: Permission = Permission::Credentials;
    pub const CREDENTIALS_PENDING: Permission = Permission::Credentials;

    pub const TABLE: [(&str, Permission); 10] = [
        ("POST /start", START),
        ("POST /stop", STOP),
        ("POST /reset", RESET),
        ("POST /retry", RETRY),
        ("GET /deployments?operator=", DEPLOYMENTS),
        ("GET /settings", SETTINGS),
        ("POST /settings", SETTINGS),
        ("GET /credentials", CREDENTIALS),
        ("POST /credentials", CREDENTIALS),
        ("GET /credentials/pending", CREDENTIALS_PENDING),
    ];
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorDirective {
    pub domain: String,
    pub chain_id: u64,
    #[serde(deserialize_with = "strict_address")]
    pub contract: Address,
    #[serde(deserialize_with = "strict_b256")]
    pub seal_id: SealId,
    #[serde(deserialize_with = "strict_address")]
    pub owner: Address,
    pub base_version: i64,
    #[serde(default, deserialize_with = "strict_optional_address")]
    pub operator: Option<Address>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_recreate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    pub expires_at: i64,
    pub issued_at: i64,
    #[serde(default)]
    pub checkpoint: Option<OperatorCheckpoint>,
}

impl OperatorDirective {
    pub fn effective_permissions(&self) -> anyhow::Result<BTreeSet<Permission>> {
        match self.domain.as_str() {
            OPERATOR_DOMAIN_V1 => {
                anyhow::ensure!(
                    self.permissions.is_none(),
                    "a {OPERATOR_DOMAIN_V1} directive carries allow_recreate, not permissions"
                );
                let allow_recreate = self.allow_recreate.ok_or_else(|| {
                    anyhow::anyhow!("a {OPERATOR_DOMAIN_V1} directive requires allow_recreate")
                })?;
                if self.operator.is_none() {
                    anyhow::ensure!(
                        !allow_recreate,
                        "revocation cannot carry operator permissions"
                    );
                    return Ok(BTreeSet::new());
                }
                let mut permissions = BTreeSet::from([Permission::Start, Permission::Stop]);
                if allow_recreate {
                    permissions.insert(Permission::Recreate);
                }
                Ok(permissions)
            }
            OPERATOR_DOMAIN_V2 => {
                anyhow::ensure!(
                    self.allow_recreate.is_none(),
                    "a {OPERATOR_DOMAIN_V2} directive lists permissions; allow_recreate is not a field of it"
                );
                let names = self.permissions.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("a {OPERATOR_DOMAIN_V2} directive requires permissions")
                })?;
                let mut permissions = BTreeSet::new();
                for name in names {
                    let permission = Permission::from_name(name)
                        .ok_or_else(|| anyhow::anyhow!("unknown permission {name:?}"))?;
                    anyhow::ensure!(
                        permissions.insert(permission),
                        "permission {name:?} is listed twice"
                    );
                }
                match self.operator {
                    Some(_) => anyhow::ensure!(
                        !permissions.is_empty(),
                        "an operator directive must list at least one permission"
                    ),
                    None => anyhow::ensure!(
                        permissions.is_empty(),
                        "revocation requires permissions=[]"
                    ),
                }
                Ok(permissions)
            }
            other => anyhow::bail!("unknown operator directive domain {other:?}"),
        }
    }
}

/// A canonical block known to the signer before authorizing a new grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorCheckpoint {
    pub number: u64,
    #[serde(deserialize_with = "strict_b256")]
    pub hash: B256,
}

fn strict_hex<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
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

fn strict_address<'de, D: Deserializer<'de>>(d: D) -> Result<Address, D::Error> {
    strict_hex::<D, 20>(d).map(Address::from)
}

fn strict_b256<'de, D: Deserializer<'de>>(d: D) -> Result<B256, D::Error> {
    strict_hex::<D, 32>(d).map(B256::from)
}

fn strict_optional_address<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Address>, D::Error> {
    #[derive(Deserialize)]
    struct Strict(#[serde(deserialize_with = "strict_address")] Address);
    Ok(Option::<Strict>::deserialize(d)?.map(|Strict(address)| address))
}

#[derive(Debug, thiserror::Error)]
#[error("operator directive: {0}")]
pub struct MalformedDirective(pub String);

pub fn parse_operator_directive(bytes: &[u8]) -> Result<OperatorDirective, MalformedDirective> {
    let directive: OperatorDirective =
        serde_json::from_slice(bytes).map_err(|e| MalformedDirective(e.to_string()))?;
    if !directive.accepts_domain() {
        return Err(MalformedDirective(format!(
            "unknown domain {:?}",
            directive.domain
        )));
    }
    Ok(directive)
}

impl Canonical for OperatorDirective {
    const DOMAIN: &'static str = OPERATOR_DOMAIN_V2;
    fn domain(&self) -> &str {
        &self.domain
    }
    fn accepts_domain(&self) -> bool {
        matches!(
            self.domain.as_str(),
            OPERATOR_DOMAIN_V1 | OPERATOR_DOMAIN_V2
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperatorGrant {
    pub version: i64,
    pub owner: Address,
    pub signed_message_b64: String,
    pub signature: Bytes,
    /// Records successful checkpoint-ownership admission for this exact grant.
    /// This is a server-side cache, not an attestation against a malicious DB.
    #[serde(default)]
    pub checkpoint_acceptance: Option<B256>,
}

impl OperatorGrant {
    pub fn signed(&self) -> SignedOperatorGrant {
        SignedOperatorGrant {
            version: self.version,
            signed_message_b64: self.signed_message_b64.clone(),
            signature: self.signature.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOperatorGrant {
    pub version: i64,
    pub signed_message_b64: String,
    pub signature: Bytes,
}

pub fn checkpoint_acceptance_digest(grant: &OperatorGrant) -> anyhow::Result<B256> {
    let proof = base64::engine::general_purpose::STANDARD.decode(&grant.signed_message_b64)?;
    Ok(keccak256(
        (
            keccak256(b"AgenticID.OperatorCheckpointAcceptance.v1"),
            keccak256(proof),
            keccak256(grant.signature.as_ref()),
            grant.owner,
            grant.version,
        )
            .abi_encode(),
    ))
}

#[derive(Clone, Debug)]
pub struct OperatorUpdate {
    pub version: i64,
    pub retired_sandbox_id: Option<String>,
}

/// Included at the top level of an operator-signed sandbox envelope. The
/// provider authenticates the original bytes and ignores this extra field.
/// Binding the revision here also protects queued work against revoke/regrant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeBinding {
    pub chain_id: u64,
    pub contract: Address,
    pub seal_id: SealId,
    pub operator_version: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecyclePermission {
    Resume,
    Stop,
    Provision,
    Recreate,
}

impl LifecyclePermission {
    pub fn permitted(self, permissions: &BTreeSet<Permission>) -> bool {
        match self {
            LifecyclePermission::Resume => permissions.contains(&route::START),
            LifecyclePermission::Stop => permissions.contains(&route::STOP),
            LifecyclePermission::Provision => {
                permissions.contains(&route::START) || permissions.contains(&route::RESET)
            }
            LifecyclePermission::Recreate => permissions.contains(&route::RESET),
        }
    }
}

pub fn retry_creates_sandbox(deployment: &Deployment) -> bool {
    matches!(
        deployment.container_stage,
        StageStatus::Failed { .. } | StageStatus::Stopped { .. }
    ) || (matches!(deployment.container_stage, StageStatus::NotStarted)
        && deployment.sandbox_id.is_none())
}

/// The API and queued worker use the same first-provision boundary, including
/// conservative handling of an inconsistent or historically imported row.
pub fn create_permission(deployment: &Deployment) -> LifecyclePermission {
    if deployment.sandbox_id.as_deref().unwrap_or("").is_empty()
        && deployment.provisioned_at.is_none()
    {
        LifecyclePermission::Provision
    } else {
        LifecyclePermission::Recreate
    }
}

/// Dependency outages must remain distinguishable from an invalid grant or
/// signature at the HTTP boundary. All variants still fail closed.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeAuthorizationError {
    #[error("{0}")]
    Denied(anyhow::Error),
    #[error("owner_of: {0}")]
    ChainUnavailable(#[source] anyhow::Error),
    #[error("runtime authorization storage: {0}")]
    StoreUnavailable(#[source] anyhow::Error),
}

impl RuntimeAuthorizationError {
    fn classify(error: anyhow::Error) -> Self {
        match error.downcast::<Self>() {
            Ok(error) => error,
            Err(error) => Self::Denied(error),
        }
    }
}

/// An operator's create request confers no image, process or configuration
/// control (settings go through `/settings` under the `settings` permission).
/// The attestor injects all runtime wiring after validating this small
/// request surface; SDK inference credentials are the only allowed env.
pub fn validate_operator_payload(payload: &serde_json::Value) -> anyhow::Result<()> {
    let object = payload
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("operator create payload must be an object"))?;
    anyhow::ensure!(
        object
            .keys()
            .all(|key| matches!(key.as_str(), "snapshot" | "sealed" | "env")),
        "operator create only accepts snapshot, sealed and inference credentials"
    );
    anyhow::ensure!(
        object.get("sealed").and_then(|v| v.as_bool()) == Some(true),
        "operator provisioning requires a sealed sandbox"
    );
    if let Some(env) = object.get("env") {
        let env = env
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("operator env must be an object"))?;
        anyhow::ensure!(
            env.iter().all(
                |(key, value)| matches!(key.as_str(), "API_KEY" | "SEAL_SECRET_ENV")
                    && value.is_string()
            ),
            "operator env only accepts inference credentials"
        );
        anyhow::ensure!(
            !(env.contains_key("API_KEY") && env.contains_key("SEAL_SECRET_ENV")),
            "pass one inference credential format"
        );
    }
    Ok(())
}

/// Both acceptance and execution validate the current configured image. The
/// worker must repeat this after queueing because deployment/config may change.
pub fn validate_operator_snapshot(
    cfg: &Config,
    framework: Option<&str>,
    payload: &serde_json::Value,
) -> anyhow::Result<()> {
    validate_operator_payload(payload)?;
    // LEGACY(framework-migration): an agent recorded on a retired framework
    // is created on 0g-harness.
    let framework = crate::retired_frameworks::created_on(framework).ok_or_else(|| {
        anyhow::anyhow!("operator provisioning requires the agent's recorded framework")
    })?;
    let entry = cfg
        .frameworks
        .iter()
        .find(|entry| entry.name == framework)
        .ok_or_else(|| {
            anyhow::anyhow!("operator provisioning requires a supported agent framework")
        })?;
    let snapshot = entry.image.as_deref().unwrap_or(&cfg.sandbox_snapshot);
    anyhow::ensure!(
        payload.get("snapshot").and_then(|value| value.as_str()) == Some(snapshot),
        "operator provisioning must use the agent's configured sealed snapshot"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct RuntimePrincipal {
    pub owner: Address,
    pub actor: Address,
    pub operator_version: Option<i64>,
}

pub fn verify_operator_directive(
    signed_b64: &str,
    signature: &[u8],
    owner: Address,
    chain_id: u64,
    contract: Address,
    seal_id: SealId,
    crypto: &dyn CryptoModule,
) -> anyhow::Result<OperatorDirective> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(signed_b64.as_bytes())
        .map_err(|e| MalformedDirective(format!("signed_message_b64: {e}")))?;
    let recovered = crypto
        .recover_signer(&crate::sandbox::eip191_digest(&bytes), signature)
        .map_err(|e| anyhow::anyhow!("operator directive signature: {e}"))?;
    anyhow::ensure!(
        recovered == owner,
        "operator directive signer mismatch (recovered {recovered}, expected {owner})"
    );
    let d = parse_operator_directive(&bytes)?;
    anyhow::ensure!(d.owner == owner, "operator directive owner mismatch");
    anyhow::ensure!(
        d.chain_id == chain_id && d.contract == contract && d.seal_id == seal_id,
        "operator directive belongs to a different chain, contract or agent"
    );
    anyhow::ensure!(
        d.base_version >= 0 && d.base_version < i64::MAX,
        "invalid operator base version"
    );
    anyhow::ensure!(
        d.expires_at >= 0 && d.issued_at > 0,
        "invalid operator timestamps"
    );
    anyhow::ensure!(
        d.operator != Some(Address::ZERO),
        "operator cannot be the zero address"
    );
    if d.operator.is_none() {
        anyhow::ensure!(
            d.allow_recreate != Some(true) && d.expires_at == 0,
            "revocation cannot carry operator permissions"
        );
    }
    Ok(d)
}

pub async fn live_owner(chain: &dyn ChainClient, d: &Deployment) -> anyhow::Result<Address> {
    match d.agent_id {
        Some(agent) => chain.owner_of(agent).await,
        None => Ok(d.owner),
    }
}

/// Re-verify the owner's original signature rather than trusting editable DB
/// columns. A transfer/revocation version bump invalidates the stored proof.
pub fn verify_operator_grant(
    grant: &OperatorGrant,
    owner: Address,
    chain_id: u64,
    contract: Address,
    seal_id: SealId,
    crypto: &dyn CryptoModule,
) -> anyhow::Result<OperatorDirective> {
    let directive =
        verify_operator_grant_metadata(grant, owner, chain_id, contract, seal_id, crypto)?;
    anyhow::ensure!(
        directive.operator.is_some(),
        "operator authorization was revoked"
    );
    anyhow::ensure!(
        directive.expires_at == 0 || directive.expires_at > chrono::Utc::now().timestamp(),
        "operator authorization expired"
    );
    Ok(directive)
}

/// Transfer reconciliation also needs the checkpoint of expired appointments.
/// Validate provenance without granting runtime permission; a revocation's
/// checkpoint, including in a legacy proof, must never exempt a transfer.
pub fn verify_operator_grant_metadata(
    grant: &OperatorGrant,
    owner: Address,
    chain_id: u64,
    contract: Address,
    seal_id: SealId,
    crypto: &dyn CryptoModule,
) -> anyhow::Result<OperatorDirective> {
    anyhow::ensure!(
        grant.owner == owner,
        "operator grant belongs to a previous owner"
    );
    let d = verify_operator_directive(
        &grant.signed_message_b64,
        grant.signature.as_ref(),
        owner,
        chain_id,
        contract,
        seal_id,
        crypto,
    )?;
    anyhow::ensure!(
        grant.version == d.base_version + 1,
        "operator grant version no longer valid"
    );
    if d.operator.is_some() && d.checkpoint.is_some() {
        anyhow::ensure!(
            grant.checkpoint_acceptance == Some(checkpoint_acceptance_digest(grant)?),
            "operator checkpoint admission is missing or does not match this grant; renew the authorization"
        );
    }
    Ok(d)
}

/// Accepted grants need only historical headers at runtime. Checkpoint
/// ownership is admitted once at PUT, without requiring historical state.
pub async fn validate_operator_checkpoint(
    chain: &dyn ChainClient,
    directive: &OperatorDirective,
) -> Result<(), RuntimeAuthorizationError> {
    if let Some(checkpoint) = directive.checkpoint.as_ref() {
        let canonical = chain
            .is_checkpoint_canonical(checkpoint)
            .await
            .map_err(RuntimeAuthorizationError::ChainUnavailable)?;
        if !canonical {
            return Err(RuntimeAuthorizationError::Denied(anyhow::anyhow!(
                "operator checkpoint is not canonical"
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ActiveGrant {
    pub grant: OperatorGrant,
    pub directive: OperatorDirective,
    pub operator: Address,
    pub permissions: BTreeSet<Permission>,
}

impl ActiveGrant {
    pub fn permits(&self, permission: Permission) -> bool {
        self.permissions.contains(&permission)
    }
}

pub async fn active_grant(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    owner: Address,
) -> Result<ActiveGrant, RuntimeAuthorizationError> {
    async {
        anyhow::ensure!(
            d.agent_id.is_some(),
            "operator cannot authorize an unminted agent"
        );
        let grant = repo
            .operator_grant(d.seal_id)
            .await
            .map_err(RuntimeAuthorizationError::StoreUnavailable)?
            .ok_or_else(|| anyhow::anyhow!("no operator is authorized for this agent"))?;
        let directive =
            verify_operator_grant(&grant, owner, chain_id, contract, d.seal_id, crypto)?;
        validate_operator_checkpoint(chain, &directive).await?;
        let permissions = directive.effective_permissions()?;
        let operator = directive
            .operator
            .ok_or_else(|| anyhow::anyhow!("operator authorization was revoked"))?;
        anyhow::ensure!(
            operator != d.agent_seal_addr,
            "the operator cannot be the agent's own seal address"
        );
        Ok(ActiveGrant {
            grant,
            directive,
            operator,
            permissions,
        })
    }
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

#[derive(Clone, Debug)]
pub struct DelegatedSigner {
    pub holder: Address,
    pub via_record: bool,
}

fn delegation_denied(refusal: DelegationRefusal, scope: &str) -> RuntimeAuthorizationError {
    RuntimeAuthorizationError::Denied(anyhow::anyhow!("{scope}: {refusal}"))
}

pub async fn authorize_delegate(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    delegations: &dyn DelegationRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    owner: Address,
    owner_since: i64,
    signer: Address,
    permission: Permission,
    presented: Option<&PresentedDelegation>,
) -> Result<DelegatedSigner, RuntimeAuthorizationError> {
    async {
        let now = chrono::Utc::now().timestamp();
        if let Some(presented) = presented {
            verify_delegation_signature(
                &presented.record,
                &presented.signature,
                chain_id,
                contract,
            )
            .map_err(|r| delegation_denied(r, "delegation"))?;
            let record = &presented.record;
            let revoked = delegations
                .is_revoked(record.owner, &record.kind, record.issued_at, record.id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
            check_delegation_rules(
                record,
                signer,
                d.seal_id,
                d.agent_seal_addr,
                owner,
                owner_since,
                permission.as_str(),
                now,
                |id| id == record.id && revoked,
            )
            .map_err(|r| delegation_denied(r, "delegation"))?;
            delegations
                .record_seen(record, &presented.signature, chrono::Utc::now())
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
            return Ok(DelegatedSigner {
                holder: record.holder,
                via_record: true,
            });
        }
        let active = active_grant(chain, crypto, repo, chain_id, contract, d, owner).await?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&active.grant.signed_message_b64)
            .map_err(|e| {
                RuntimeAuthorizationError::Denied(anyhow::anyhow!("operator grant: {e}"))
            })?;
        let record = from_operator_directive(&active.directive, &bytes)
            .map_err(RuntimeAuthorizationError::Denied)?;
        let revoked = delegations
            .is_revoked(owner, &record.kind, record.issued_at, record.id)
            .await
            .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
        check_delegation_rules(
            &record,
            signer,
            d.seal_id,
            d.agent_seal_addr,
            owner,
            0,
            permission.as_str(),
            now,
            |id| id == record.id && revoked,
        )
        .map_err(|r| delegation_denied(r, "operator"))?;
        Ok(DelegatedSigner {
            holder: record.holder,
            via_record: false,
        })
    }
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

pub async fn authorize_runtime(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    delegations: &dyn DelegationRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
    owner_since: i64,
    presented: Option<&PresentedDelegation>,
) -> Result<RuntimePrincipal, RuntimeAuthorizationError> {
    authorize_runtime_inner(
        chain,
        crypto,
        repo,
        delegations,
        chain_id,
        contract,
        d,
        envelope,
        permission,
        owner_since,
        false,
        presented,
    )
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

pub async fn authorize_retry(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    delegations: &dyn DelegationRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    envelope: &SandboxEnvelope,
) -> Result<RuntimePrincipal, RuntimeAuthorizationError> {
    authorize_runtime_inner(
        chain,
        crypto,
        repo,
        delegations,
        chain_id,
        contract,
        d,
        envelope,
        create_permission(d),
        0,
        true,
        None,
    )
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

async fn authorize_runtime_inner(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    delegations: &dyn DelegationRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
    owner_since: i64,
    retry: bool,
    presented: Option<&PresentedDelegation>,
) -> anyhow::Result<RuntimePrincipal> {
    let message = verify_envelope(envelope, crypto)?;
    let owner = live_owner(chain, d)
        .await
        .map_err(RuntimeAuthorizationError::ChainUnavailable)?;
    let actor = envelope.wallet_address;
    let expected_action = match permission {
        LifecyclePermission::Resume => "start",
        LifecyclePermission::Stop => "stop",
        LifecyclePermission::Provision | LifecyclePermission::Recreate => "create",
    };
    anyhow::ensure!(
        message.action == expected_action,
        "runtime envelope action mismatch"
    );
    let mut principal = RuntimePrincipal {
        owner,
        actor,
        operator_version: None,
    };
    let mut session_record = false;

    if actor != owner {
        if let Some(presented) = presented {
            let record = &presented.record;
            anyhow::ensure!(
                record.kind == KIND_SESSION,
                "only a session delegation record may authorize a runtime envelope"
            );
            anyhow::ensure!(
                matches!(
                    permission,
                    LifecyclePermission::Resume | LifecyclePermission::Stop
                ),
                "a delegation record cannot create, replace or retry a sandbox: money and provisioning stay with the owner's own signature"
            );
            verify_delegation_signature(record, &presented.signature, chain_id, contract)
                .map_err(|r| anyhow::anyhow!("delegation: {r}"))?;
            let revoked = delegations
                .is_revoked(record.owner, &record.kind, record.issued_at, record.id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
            check_delegation_rules(
                record,
                actor,
                d.seal_id,
                d.agent_seal_addr,
                owner,
                owner_since,
                match permission {
                    LifecyclePermission::Stop => route::STOP.as_str(),
                    _ => route::START.as_str(),
                },
                chrono::Utc::now().timestamp(),
                |id| id == record.id && revoked,
            )
            .map_err(|r| anyhow::anyhow!("delegation: {r}"))?;
            delegations
                .record_seen(record, &presented.signature, chrono::Utc::now())
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
            session_record = true;
        } else {
            let active = active_grant(chain, crypto, repo, chain_id, contract, d, owner).await?;
            anyhow::ensure!(
                active.operator == actor,
                "signer is not the authorized operator"
            );
            if retry {
                anyhow::ensure!(
                    active.permits(route::RETRY),
                    "operator is not authorized to retry"
                );
            }
            if !retry || retry_creates_sandbox(d) {
                anyhow::ensure!(
                    permission.permitted(&active.permissions),
                    "{}",
                    match permission {
                        LifecyclePermission::Resume =>
                            "operator is not authorized to start the sandbox",
                        LifecyclePermission::Stop =>
                            "operator is not authorized to stop the sandbox",
                        LifecyclePermission::Provision =>
                            "operator is not authorized to create the sandbox",
                        LifecyclePermission::Recreate =>
                            "operator is not authorized to recreate the sandbox",
                    }
                );
            }
            if permission == LifecyclePermission::Provision {
                anyhow::ensure!(
                    create_permission(d) == LifecyclePermission::Provision,
                    "existing sandbox requires recreate permission"
                );
            }
            let grant = active.grant;
            let binding = message.agentic_id.as_ref().ok_or_else(|| {
                anyhow::anyhow!("operator envelope must bind the agent and grant version")
            })?;
            anyhow::ensure!(
                binding.chain_id == chain_id
                    && binding.contract == contract
                    && binding.seal_id == d.seal_id
                    && binding.operator_version == grant.version,
                "operator envelope agent or authorization version mismatch"
            );
            let now = chrono::Utc::now().timestamp();
            anyhow::ensure!(
                message.expires_at > now && message.expires_at <= now + 300,
                "operator envelope expired or validity exceeds five minutes"
            );
            let provider = message.provider.as_deref().unwrap_or("");
            anyhow::ensure!(
                provider
                    .parse::<Address>()
                    .is_ok_and(|a| a != Address::ZERO),
                "operator envelope must bind a provider"
            );
            anyhow::ensure!(
                !message.nonce.is_empty(),
                "operator envelope nonce is required"
            );
            principal.operator_version = Some(grant.version);
        }
    }

    let authority = if session_record { owner } else { actor };
    match permission {
        LifecyclePermission::Resume | LifecyclePermission::Stop => {
            // Existing owner envelopes with an empty resource remain compatible
            // at the API edge; the provider remains the authoritative verifier.
            if authority != owner || !message.resource_id.is_empty() {
                anyhow::ensure!(
                    d.sandbox_id.as_deref() == Some(message.resource_id.as_str())
                        && !message.resource_id.is_empty(),
                    "runtime envelope addresses a different sandbox"
                );
            }
            if let Some(boot) = repo
                .boot_authorization(d.seal_id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
            {
                anyhow::ensure!(
                    boot.owner == Some(owner),
                    "sandbox belongs to a previous agent owner"
                );
                anyhow::ensure!(boot.operator.unwrap_or(owner) == authority,
                    "sandbox is controlled and funded by another wallet; recreate with the intended operator");
            } else if authority != owner {
                anyhow::bail!("legacy sandbox must be recreated by its operator before delegated lifecycle calls");
            }
        }
        LifecyclePermission::Provision | LifecyclePermission::Recreate => {
            anyhow::ensure!(
                message.resource_id.is_empty(),
                "create envelope resource_id must be empty"
            );
            if actor != owner {
                validate_operator_payload(&message.payload)?;
            }
        }
    }
    Ok(principal)
}

fn named_operator(grant: &OperatorGrant) -> Option<Address> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&grant.signed_message_b64)
        .ok()?;
    serde_json::from_slice::<OperatorDirective>(&bytes)
        .ok()?
        .operator
}

pub const MAX_OPERATED: usize = 256;
const OPERATED_CONCURRENCY: usize = 8;

pub async fn operated_deployments(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    delegations: &dyn DelegationRepo,
    chain_id: u64,
    contract: Address,
    operator: Address,
    permission: Permission,
) -> Result<Vec<Deployment>, RuntimeAuthorizationError> {
    let grants = repo
        .list_operator_grants()
        .await
        .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
    let candidates: Vec<SealId> = grants
        .into_iter()
        .filter(|(_, grant)| named_operator(grant) == Some(operator))
        .map(|(seal, _)| seal)
        .take(MAX_OPERATED)
        .collect();
    let checks = futures::stream::iter(candidates)
        .map(|seal| async move {
            let Some(d) = repo
                .get(seal)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
            else {
                return Ok(None);
            };
            let Some(agent) = d.agent_id else {
                return Ok(None);
            };
            let owner = chain
                .owner_of(agent)
                .await
                .map_err(RuntimeAuthorizationError::ChainUnavailable)?;
            match authorize_delegate(
                chain,
                crypto,
                repo,
                delegations,
                chain_id,
                contract,
                &d,
                owner,
                0,
                operator,
                permission,
                None,
            )
            .await
            {
                Ok(_) => Ok(Some(d)),
                Err(RuntimeAuthorizationError::Denied(_)) => Ok(None),
                Err(error) => Err(error),
            }
        })
        .buffer_unordered(OPERATED_CONCURRENCY)
        .collect::<Vec<Result<Option<Deployment>, RuntimeAuthorizationError>>>()
        .await;
    let mut out = Vec::new();
    let mut failure = None;
    for check in checks {
        match check {
            Ok(Some(d)) => out.push(d),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%operator, %error, "operated agent left out of the listing");
                failure.get_or_insert(error);
            }
        }
    }
    if let (true, Some(error)) = (out.is_empty(), failure) {
        return Err(error);
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(out)
}

pub async fn revalidate_retry(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    envelope: &SandboxEnvelope,
) -> Result<RuntimePrincipal, RuntimeAuthorizationError> {
    async {
        let owner = live_owner(chain, d)
            .await
            .map_err(RuntimeAuthorizationError::ChainUnavailable)?;
        let actor = envelope.wallet_address;
        if actor == owner {
            return Ok(RuntimePrincipal {
                owner,
                actor,
                operator_version: None,
            });
        }
        let message = verify_envelope(envelope, crypto)?;
        let active = active_grant(chain, crypto, repo, chain_id, contract, d, owner).await?;
        anyhow::ensure!(
            active.operator == actor,
            "signer is no longer the agent's owner or its operator"
        );
        anyhow::ensure!(
            active.permits(route::RETRY),
            "operator is no longer authorized to retry"
        );
        if retry_creates_sandbox(d) {
            anyhow::ensure!(
                create_permission(d).permitted(&active.permissions),
                "operator is no longer authorized to create the sandbox"
            );
        }
        let binding = message.agentic_id.as_ref().ok_or_else(|| {
            anyhow::anyhow!("operator envelope must bind the agent and grant version")
        })?;
        anyhow::ensure!(
            binding.chain_id == chain_id
                && binding.contract == contract
                && binding.seal_id == d.seal_id
                && binding.operator_version == active.grant.version,
            "operator envelope agent or authorization version changed"
        );
        Ok(RuntimePrincipal {
            owner,
            actor,
            operator_version: Some(active.grant.version),
        })
    }
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

/// Recheck authority after a provider operation without expiring a request
/// that was valid when it was submitted. The caller separately fences the
/// captured boot generation and sandbox mapping when committing its result.
pub async fn revalidate_runtime_principal(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    principal: &RuntimePrincipal,
) -> Result<(), RuntimeAuthorizationError> {
    async {
        let owner = live_owner(chain, d)
            .await
            .map_err(RuntimeAuthorizationError::ChainUnavailable)?;
        anyhow::ensure!(owner == principal.owner, "runtime owner changed");
        if let Some(version) = principal.operator_version {
            anyhow::ensure!(
                d.agent_id.is_some(),
                "operator cannot authorize an unminted agent"
            );
            let grant = repo
                .operator_grant(d.seal_id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
                .ok_or_else(|| anyhow::anyhow!("runtime operator authorization is missing"))?;
            let directive =
                verify_operator_grant(&grant, owner, chain_id, contract, d.seal_id, crypto)?;
            validate_operator_checkpoint(chain, &directive).await?;
            anyhow::ensure!(
                grant.version == version && directive.operator == Some(principal.actor),
                "runtime operator authorization changed"
            );
        } else {
            anyhow::ensure!(
                principal.actor == owner,
                "runtime signer is not the current owner"
            );
        }
        Ok(())
    }
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

/// Every key-delivery and authenticated status path checks the operator
/// revision as well as NFT ownership. Old containers cannot renew a receipt
/// after their delegation expires or is revoked.
pub async fn validate_boot_operator(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    boot: &super::status::BootAuthorization,
) -> Result<(), RuntimeAuthorizationError> {
    async {
        let owner = live_owner(chain, d)
            .await
            .map_err(RuntimeAuthorizationError::ChainUnavailable)?;
        anyhow::ensure!(
            boot.enabled && boot.owner == Some(owner),
            "boot belongs to a previous owner or was revoked"
        );
        if let Some(actor) = boot.operator {
            let grant = repo
                .operator_grant(d.seal_id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
                .ok_or_else(|| anyhow::anyhow!("boot operator authorization is missing"))?;
            let directive =
                verify_operator_grant(&grant, owner, chain_id, contract, d.seal_id, crypto)?;
            anyhow::ensure!(
                d.agent_id.is_some(),
                "operator cannot authorize an unminted agent"
            );
            validate_operator_checkpoint(chain, &directive).await?;
            anyhow::ensure!(
                directive.operator == Some(actor) && boot.operator_version == Some(grant.version),
                "boot operator authorization changed"
            );
        } else {
            anyhow::ensure!(
                boot.operator_version.is_none(),
                "inconsistent boot operator binding"
            );
        }
        Ok(())
    }
    .await
    .map_err(RuntimeAuthorizationError::classify)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn shared_table() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../docs/delegation-permissions.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).expect("shared permission table"))
            .expect("shared permission table is JSON")
    }

    fn names(value: &serde_json::Value) -> Vec<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    fn directive(domain: &str, operator: bool) -> OperatorDirective {
        OperatorDirective {
            domain: domain.into(),
            chain_id: 1,
            contract: Address::ZERO,
            seal_id: B256::repeat_byte(1),
            owner: Address::repeat_byte(2),
            base_version: 0,
            operator: operator.then(|| Address::repeat_byte(3)),
            allow_recreate: None,
            permissions: None,
            expires_at: 0,
            issued_at: 1,
            checkpoint: None,
        }
    }

    fn listing(permissions: &BTreeSet<Permission>) -> Vec<String> {
        permissions.iter().map(|p| p.as_str().to_string()).collect()
    }

    #[test]
    fn permission_names_domains_and_route_table_equal_the_shared_table() {
        let table = shared_table();
        let rust: Vec<String> = Permission::ALL.iter().map(|p| p.as_str().into()).collect();
        assert_eq!(rust, names(&table["permissions"]), "names and order");
        for p in Permission::ALL {
            assert_eq!(Permission::from_name(p.as_str()), Some(p));
            assert_eq!(serde_json::to_value(p).unwrap(), json!(p.as_str()));
        }
        assert_eq!(table["directive_domains"]["v1"], OPERATOR_DOMAIN_V1);
        assert_eq!(table["directive_domains"]["v2"], OPERATOR_DOMAIN_V2);

        let routes: BTreeMap<String, String> = table["attestor_routes"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let rust: BTreeMap<String, String> = route::TABLE
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_str().to_string()))
            .collect();
        assert_eq!(rust.len(), route::TABLE.len(), "no route listed twice");
        assert_eq!(rust, routes);
        let all: BTreeSet<Permission> = BTreeSet::from([route::START]);
        assert!(LifecyclePermission::Resume.permitted(&all));
        assert!(LifecyclePermission::Stop.permitted(&BTreeSet::from([route::STOP])));
        assert!(LifecyclePermission::Recreate.permitted(&BTreeSet::from([route::RESET])));

        for (_, name) in table["sealed_tags"].as_object().unwrap().iter() {
            assert!(
                Permission::from_name(name.as_str().unwrap()).is_some(),
                "{name}"
            );
        }
        let signatures = table["sealed_signatures"].as_object().unwrap();
        assert_eq!(signatures.len(), 2);
        assert_eq!(
            signatures["CredentialSet"].as_str().unwrap(),
            "owner",
            "a credential set is always signed by the owner's own wallet"
        );
        assert_eq!(signatures["Approval"].as_str().unwrap(), "credentials");
        for owner_only in names(&table["owner_only"]) {
            assert!(
                !route::TABLE.iter().any(|(r, _)| *r == owner_only),
                "{owner_only} must stay owner-only"
            );
        }
        for not_a_permission in [
            "transfer", "clone", "operator", "notify", "all", "*", "Start",
        ] {
            assert_eq!(Permission::from_name(not_a_permission), None);
        }
    }

    #[test]
    fn v1_directives_read_as_the_shared_v1_permissions() {
        let table = shared_table();
        for (allow_recreate, key) in [
            (false, "allow_recreate_false"),
            (true, "allow_recreate_true"),
        ] {
            let mut d = directive(OPERATOR_DOMAIN_V1, true);
            d.allow_recreate = Some(allow_recreate);
            assert_eq!(
                listing(&d.effective_permissions().unwrap()),
                names(&table["v1_permissions"][key])
            );
        }
        let mut revoke = directive(OPERATOR_DOMAIN_V1, false);
        revoke.allow_recreate = Some(false);
        assert!(revoke.effective_permissions().unwrap().is_empty());
        revoke.allow_recreate = Some(true);
        assert!(revoke.effective_permissions().is_err());
        assert!(directive(OPERATOR_DOMAIN_V1, true)
            .effective_permissions()
            .is_err());
        let mut listed = directive(OPERATOR_DOMAIN_V1, true);
        listed.allow_recreate = Some(false);
        listed.permissions = Some(vec!["start".into()]);
        assert!(listed.effective_permissions().is_err());
    }

    #[test]
    fn v2_directives_list_known_distinct_permissions_explicitly() {
        let with = |operator: bool, list: &[&str]| {
            let mut d = directive(OPERATOR_DOMAIN_V2, operator);
            d.permissions = Some(list.iter().map(|s| s.to_string()).collect());
            d.effective_permissions()
        };
        assert_eq!(
            listing(&with(true, &["session", "start", "stop"]).unwrap()),
            ["start", "stop", "session"]
        );
        let all: Vec<&str> = Permission::ALL.iter().map(|p| p.as_str()).collect();
        assert_eq!(with(true, &all).unwrap().len(), 10);
        assert!(with(true, &["approve"]).is_err());
        assert!(with(false, &[]).unwrap().is_empty());
        for (operator, list) in [
            (true, &["start", "transfer"][..]),
            (true, &["start", "start"]),
            (true, &[]),
            (true, &["all"]),
            (true, &["*"]),
            (false, &["start"]),
        ] {
            assert!(with(operator, list).is_err(), "{operator} {list:?}");
        }
        assert!(directive(OPERATOR_DOMAIN_V2, true)
            .effective_permissions()
            .is_err());
        let mut both = directive(OPERATOR_DOMAIN_V2, true);
        both.permissions = Some(vec!["start".into()]);
        both.allow_recreate = Some(false);
        assert!(both.effective_permissions().is_err());
        assert!(directive("AgenticID.Operator.v3", true)
            .effective_permissions()
            .is_err());
    }

    #[test]
    fn directive_fields_are_read_as_strictly_as_sealed_reads_them() {
        let good = json!({
            "domain": OPERATOR_DOMAIN_V2, "chain_id": 1,
            "contract": format!("{:#x}", Address::repeat_byte(4)),
            "seal_id": format!("{:#x}", B256::repeat_byte(1)),
            "owner": format!("{:#x}", Address::repeat_byte(2)),
            "base_version": 0, "operator": format!("{:#x}", Address::repeat_byte(3)),
            "permissions": ["start"], "expires_at": 0, "issued_at": 1,
            "checkpoint": {"number": 5, "hash": format!("{:#x}", B256::repeat_byte(9))},
        });
        let parse =
            |v: &serde_json::Value| parse_operator_directive(&serde_json::to_vec(v).unwrap());
        let d = parse(&good).unwrap();
        assert_eq!(d.operator, Some(Address::repeat_byte(3)));
        let mut missing_operator = good.clone();
        missing_operator.as_object_mut().unwrap().remove("operator");
        assert_eq!(parse(&missing_operator).unwrap().operator, None);
        let without_prefix = |a: Address| format!("{a:#x}").trim_start_matches("0x").to_string();
        for (field, value) in [
            ("contract", json!(without_prefix(Address::repeat_byte(4)))),
            ("owner", json!(Address::repeat_byte(2).to_vec())),
            ("operator", json!(without_prefix(Address::repeat_byte(3)))),
            ("operator", json!("0x0303")),
            (
                "seal_id",
                json!(format!("{:#x}", B256::repeat_byte(1)).trim_start_matches("0x")),
            ),
            ("seal_id", json!(B256::repeat_byte(1).to_vec())),
            ("permissions", json!([1])),
            ("permissions", json!("start")),
            (
                "checkpoint",
                json!({"number": 5, "hash": format!("{:#x}", B256::repeat_byte(9)).trim_start_matches("0x")}),
            ),
            ("domain", json!("AgenticID.Operator.v3")),
            ("Operator", json!(format!("{:#x}", Address::repeat_byte(3)))),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(parse(&bad).is_err(), "{field}: {}", bad[field]);
        }
    }

    #[test]
    fn lifecycle_actions_need_their_permission() {
        use LifecyclePermission as L;
        use Permission as P;
        let set = |list: &[P]| list.iter().copied().collect::<BTreeSet<_>>();
        assert!(L::Resume.permitted(&set(&[P::Start])));
        assert!(!L::Resume.permitted(&set(&[P::Stop, P::Recreate])));
        assert!(L::Stop.permitted(&set(&[P::Stop])));
        assert!(!L::Stop.permitted(&set(&[P::Start])));
        assert!(L::Provision.permitted(&set(&[P::Start])));
        assert!(L::Provision.permitted(&set(&[P::Recreate])));
        assert!(!L::Provision.permitted(&set(&[P::Stop, P::Retry])));
        assert!(L::Recreate.permitted(&set(&[P::Recreate])));
        assert!(!L::Recreate.permitted(&set(&[P::Start, P::Stop, P::Retry])));
    }

    #[test]
    fn operator_payload_cannot_override_runtime_or_owner_configuration() {
        let valid = json!({"snapshot":"sealed", "sealed":true,
            "env":{"SEAL_SECRET_ENV":"encrypted-inference-credential"}});
        validate_operator_payload(&valid).unwrap();
        for (field, value) in [
            ("entrypoint", json!("/bin/sh")),
            ("publicPorts", json!([8080, 3000])),
            ("volumes", json!([])),
            ("image", json!("another-image")),
            ("user", json!("root")),
        ] {
            let mut request = valid.clone();
            request[field] = value;
            assert!(
                validate_operator_payload(&request).is_err(),
                "accepted {field}"
            );
        }
        for name in [
            "NODE_OPTIONS",
            "LD_PRELOAD",
            "SEAL_OWNER_THINKING",
            "ATTESTOR_URL",
            "SEAL_BOOT_TICKET",
        ] {
            let mut request = valid.clone();
            request["env"][name] = json!("override");
            assert!(
                validate_operator_payload(&request).is_err(),
                "accepted {name}"
            );
        }
    }
}
