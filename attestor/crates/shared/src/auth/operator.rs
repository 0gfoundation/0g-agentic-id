
use super::delegation::PresentedDelegation;
use super::delegation_store::DelegationRepo;
use super::{verify_eip191_envelope, Canonical};
use crate::{
    sandbox::verify_envelope, ChainClient, Config, CryptoModule, Deployment, DeploymentRepo,
    SandboxEnvelope, SealId,
};
use alloy::primitives::{keccak256, Address, Bytes, B256};
use alloy::sol_types::SolValue;
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorDirective {
    pub domain: String,
    pub chain_id: u64,
    pub contract: Address,
    pub seal_id: SealId,
    pub owner: Address,
    pub base_version: i64,
    pub operator: Option<Address>,
    pub allow_recreate: bool,
    pub expires_at: i64,
    pub issued_at: i64,
    #[serde(default)]
    pub checkpoint: Option<OperatorCheckpoint>,
}

/// A canonical block known to the signer before authorizing a new grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorCheckpoint {
    pub number: u64,
    pub hash: B256,
}

pub const OPERATOR_DOMAIN_V1: &str = "AgenticID.Operator.v1";

impl Canonical for OperatorDirective {
    const DOMAIN: &'static str = OPERATOR_DOMAIN_V1;
    fn domain(&self) -> &str {
        &self.domain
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
    #[error("too_many_records: the owner's delegation rows are at the cap")]
    TooManyRecords,
    #[error("{0}")]
    BadEnvelopeRequest(anyhow::Error),
    #[error("{0}")]
    Refused(&'static str),
}

impl RuntimeAuthorizationError {
    pub fn classify(error: anyhow::Error) -> Self {
        match error.downcast::<Self>() {
            Ok(error) => error,
            Err(error) => Self::Denied(error),
        }
    }
}

pub fn validate_operator_payload(payload: &serde_json::Value) -> anyhow::Result<()> {
    let object = payload
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("operator create payload must be an object"))?;
    anyhow::ensure!(
        object
            .keys()
            .all(|key| matches!(key.as_str(), "snapshot" | "sealed" | "env" | "max_hourly_micros")),
        "operator create only accepts snapshot, sealed, inference credentials and the signed price"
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
    let d: OperatorDirective = verify_eip191_envelope(signed_b64, signature, owner, crypto)?;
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
            !d.allow_recreate && d.expires_at == 0,
            "revocation cannot carry operator permissions"
        );
    }
    Ok(d)
}

const NODES_LEARN_WITHIN_SECS: i64 = 60;
const NEW_AGENT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const NEW_AGENT_LOOK: std::time::Duration = std::time::Duration::from_millis(250);

pub async fn live_owner(chain: &dyn ChainClient, d: &Deployment) -> anyhow::Result<Address> {
    match d.agent_id {
        Some(agent) => once_known(d, || chain.owner_of(agent)).await,
        None => Ok(d.owner),
    }
}

pub async fn owner_lately(chain: &dyn ChainClient, d: &Deployment) -> anyhow::Result<Address> {
    match d.agent_id {
        Some(agent) => once_known(d, || chain.owner_lately(agent)).await,
        None => Ok(d.owner),
    }
}

pub async fn once_known<T, R>(d: &Deployment, read: impl Fn() -> R) -> anyhow::Result<T>
where
    R: std::future::Future<Output = anyhow::Result<T>>,
{
    let is_new = matches!(&d.mint_stage, crate::types::StageStatus::Confirmed { at }
        if crate::clock::now() - *at < chrono::Duration::seconds(NODES_LEARN_WITHIN_SECS));
    let until = tokio::time::Instant::now() + NEW_AGENT_WAIT;
    loop {
        match read().await {
            Err(error)
                if is_new
                    && crate::chain::is_execution_revert_answer(&error)
                    && tokio::time::Instant::now() < until =>
            {
                tokio::time::sleep(NEW_AGENT_LOOK).await;
            }
            answer => return answer,
        }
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

/// Why an operator's request is refused although the operator still holds the
/// office: the owner renewed the authorization while the request waited.
pub const OPERATOR_AUTHORIZATION_RENEWED: &str =
    "the operator's authorization was renewed since; sign it again";

/// The owner renewed an operator's authorization while one of its requests
/// waited in the queue: the envelope still names the version it was signed
/// under. Its answer stays as it is; only what the row tells changes.
#[derive(Debug, thiserror::Error)]
#[error("operator envelope agent or authorization version mismatch")]
pub struct OperatorVersionMismatch;

pub async fn authorize_runtime(
    chain: &dyn ChainClient,
    crypto: &dyn CryptoModule,
    repo: &dyn DeploymentRepo,
    delegations: &dyn DelegationRepo,
    chain_id: u64,
    contract: Address,
    d: &Deployment,
    live: Address,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
    owner_since: i64,
    presented: Option<&PresentedDelegation>,
    fresh_envelope: bool,
    for_the_rows_sandbox: bool,
) -> Result<RuntimePrincipal, RuntimeAuthorizationError> {
    authorize_runtime_inner(
        chain, crypto, repo, delegations, chain_id, contract, d, live, envelope, permission,
        owner_since, presented, fresh_envelope, for_the_rows_sandbox,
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
    live: Address,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
    owner_since: i64,
    presented: Option<&PresentedDelegation>,
    fresh_envelope: bool,
    for_the_rows_sandbox: bool,
) -> anyhow::Result<RuntimePrincipal> {
    let message = verify_envelope(envelope, crypto)?;
    let owner = live;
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

    let mut record_authorized = false;
    if actor != owner {
        if let Some(presented) = presented {
            let record = &presented.record;
            anyhow::ensure!(
                matches!(
                    permission,
                    LifecyclePermission::Resume | LifecyclePermission::Stop
                ),
                "a delegation record cannot create, replace or retry a sandbox: money and provisioning stay with the owner's own signature"
            );
            super::delegation::verify_delegation_signature(
                record,
                &presented.signature,
                chain_id,
                contract,
            )
            .map_err(|r| anyhow::anyhow!("delegation: {r}"))?;
            let route_permission = match permission {
                LifecyclePermission::Stop => super::delegation::route::STOP.as_str(),
                _ => super::delegation::route::START.as_str(),
            };
            let holder_seal_of_owner = repo
                .list_by_owner(record.owner)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
                .iter()
                .any(|d| d.agent_seal_addr == record.holder);
            anyhow::ensure!(
                !holder_seal_of_owner,
                "delegation: {}",
                super::delegation::DelegationRefusal::HolderIsAgentSeal
            );
            super::delegation::check_delegation_pre_store(
                record,
                actor,
                d.seal_id,
                d.agent_seal_addr,
                owner,
                route_permission,
                chrono::Utc::now().timestamp(),
            )
            .map_err(|r| anyhow::anyhow!("delegation: {r}"))?;
            let revoked = delegations
                .is_revoked(record.owner, &record.kind, record.issued_at, record.id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
            super::delegation::check_delegation_after_owner_since(
                record,
                actor,
                owner_since,
                route_permission,
                chrono::Utc::now().timestamp(),
                |id| id == record.id && revoked,
            )
            .map_err(|r| anyhow::anyhow!("delegation: {r}"))?;
            let now = chrono::Utc::now().timestamp();
            if message.expires_at <= now {
                return Err(RuntimeAuthorizationError::Refused(
                    "the request ran out before its turn came; sign it again",
                )
                .into());
            }
            anyhow::ensure!(
                message.expires_at <= now + 300,
                "record envelope expired or validity exceeds five minutes"
            );
            anyhow::ensure!(!message.nonce.is_empty(), "record envelope nonce is required");
            if message.nonce.len() > super::delegation_store::MAX_ENVELOPE_NONCE_CHARS {
                return Err(RuntimeAuthorizationError::BadEnvelopeRequest(
                    anyhow::anyhow!(
                        "envelope nonce is longer than {} characters",
                        super::delegation_store::MAX_ENVELOPE_NONCE_CHARS
                    ),
                )
                .into());
            }
            match delegations
                .record_seen(record, &presented.signature, chrono::Utc::now())
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
            {
                super::delegation_store::RecordInsert::Capped => {
                    return Err(
                        RuntimeAuthorizationError::TooManyRecords.into(),
                    );
                }
                _ => {}
            }
            if fresh_envelope {
                let first_use = delegations
                    .remember_envelope_nonce(&message.nonce)
                    .await
                    .map_err(RuntimeAuthorizationError::StoreUnavailable)?;
                anyhow::ensure!(first_use, "record envelope nonce was already used");
            }
            record_authorized = true;
        } else {
            anyhow::ensure!(
                d.agent_id.is_some(),
                "operator cannot authorize an unminted agent"
            );
            let grant = repo
                .operator_grant(d.seal_id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
                .ok_or_else(|| {
                    anyhow::anyhow!("signer is neither current owner nor an authorized operator")
                })?;
            let directive =
                verify_operator_grant(&grant, owner, chain_id, contract, d.seal_id, crypto)?;
            validate_operator_checkpoint(chain, &directive).await?;
            anyhow::ensure!(
                directive.operator == Some(actor),
                "signer is not the authorized operator"
            );
            if permission == LifecyclePermission::Recreate
                && !directive.allow_recreate
            {
                return Err(RuntimeAuthorizationError::Refused(
                    "operator is not authorized to recreate the sandbox",
                )
                .into());
            }
            if permission == LifecyclePermission::Provision {
                anyhow::ensure!(
                    create_permission(d) == LifecyclePermission::Provision,
                    "existing sandbox requires recreate permission"
                );
            }
            let binding = message.agentic_id.as_ref().ok_or_else(|| {
                anyhow::anyhow!("operator envelope must bind the agent and grant version")
            })?;
            anyhow::ensure!(
                binding.chain_id == chain_id
                    && binding.contract == contract
                    && binding.seal_id == d.seal_id,
                "operator envelope agent or authorization version mismatch"
            );
            if binding.operator_version != grant.version {
                if binding.operator_version < grant.version {
                    return Err(anyhow::Error::new(OperatorVersionMismatch));
                }
                anyhow::bail!("operator envelope agent or authorization version mismatch");
            }
            let now = chrono::Utc::now().timestamp();
            if message.expires_at <= now {
                return Err(RuntimeAuthorizationError::Refused(
                    "the request ran out before its turn came; sign it again",
                )
                .into());
            }
            anyhow::ensure!(
                message.expires_at <= now + 300,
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

    match permission {
        LifecyclePermission::Resume | LifecyclePermission::Stop => {
            // Existing owner envelopes with an empty resource remain compatible
            // at the API edge; the provider remains the authoritative verifier.
            let authority = if record_authorized { owner } else { actor };
            if !for_the_rows_sandbox && (authority != owner || !message.resource_id.is_empty()) {
                if !(d.sandbox_id.as_deref() == Some(message.resource_id.as_str())
                    && !message.resource_id.is_empty())
                {
                    return Err(RuntimeAuthorizationError::Refused(
                        crate::sandbox::NOT_CURRENT_SANDBOX,
                    )
                    .into());
                }
            }
            if let Some(boot) = repo
                .boot_authorization(d.seal_id)
                .await
                .map_err(RuntimeAuthorizationError::StoreUnavailable)?
            {
                if !(for_the_rows_sandbox || boot.owner == Some(owner)) {
                    return Err(RuntimeAuthorizationError::Refused(
                        "sandbox belongs to a previous agent owner",
                    )
                    .into());
                }
                if !(for_the_rows_sandbox || boot.operator.unwrap_or(owner) == authority) {
                    return Err(RuntimeAuthorizationError::Refused(
                        "sandbox is controlled and funded by another wallet; recreate with the intended operator",
                    )
                    .into());
                }
            } else if authority != owner {
                return Err(RuntimeAuthorizationError::Refused(
                    "legacy sandbox must be recreated by its operator before delegated lifecycle calls",
                )
                .into());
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

    #[test]
    fn an_array_form_operator_directive_is_refused() {
        use crate::crypto::RealCrypto;
        use crate::sandbox::eip191_digest;
        use alloy::signers::local::PrivateKeySigner;
        use alloy::signers::SignerSync;
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

        let signer = PrivateKeySigner::random();
        let bytes = serde_json::to_vec(&json!([
            OPERATOR_DOMAIN_V1,
            1u64,
            Address::ZERO,
            B256::repeat_byte(0xaa),
            signer.address(),
            0i64,
            serde_json::Value::Null,
            false,
            0i64,
            1i64,
        ]))
        .unwrap();
        let digest = eip191_digest(&bytes);
        let sig: Vec<u8> = signer.sign_hash_sync(&B256::from(digest)).unwrap().into();
        let err = verify_operator_directive(
            &B64.encode(&bytes),
            &sig,
            signer.address(),
            1,
            Address::ZERO,
            B256::repeat_byte(0xaa),
            &RealCrypto::new_for_test([0x42u8; 32]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("JSON object"), "got: {err}");
    }
}
