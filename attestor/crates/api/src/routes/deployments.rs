//! GET /deployments — list deployments this attestor has handled.
//!
//! Two response shapes, by privacy tier (issue #64):
//!
//! - **No query param → public, minimal.** Anyone can list, but each row
//!   carries only non-sensitive fields (seal_id, agent_id, owner-when-minted,
//!   agent_seal_addr-when-minted, framework, agent_card, phase, created_at).
//!   Used by the Discovery page. `owner` and `agent_seal_addr` appear only
//!   for MINTED rows — both chain-public once the agent exists (ownerOf /
//!   getAgentSeal) anyway; unminted rows keep them withheld. Deliberately
//!   omits `sandbox_id` and provisioning stages/errors — those leaked
//!   fleet/URL enumeration to the whole world.
//! - **`?owner=0x…` → authenticated, full(er).** Gated by an EIP-191 owner
//!   signature (`X-Auth-Message` = `0GDeployments:<owner>:<ts>`,
//!   `X-Auth-Signature`); the recovered signer must equal `<owner>` and the
//!   timestamp must be fresh. Returns the operational fields an owner needs for
//!   their own agents (stages, sandbox_id, provision error, the container's
//!   last status report, …).
//!
//! Neither shape ever serializes the container record (key, image and
//! provider instance recorded at provision), nor `i_data` /
//! `provision_deadline` / `last_provision_error_at` / `updated_at` (unused by
//! any client).

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use alloy::primitives::Address;
use attestor_shared::releases::{self, MigrationNotice};
use attestor_shared::sandbox::eip191_digest;
use attestor_shared::{AgentId, ContainerStatus, Deployment, DeploymentPhase, SealId, StageStatus};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Freshness window for the owner-auth signature (seconds, ±).
const AUTH_WINDOW_SECS: i64 = 300;

#[derive(Deserialize)]
pub struct Params {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    operator: Option<String>,
    /// `slim=1` drops `agent_card.image` from every row: the embedded avatar
    /// data-URI is ~95% of the listing payload and terminal/CLI consumers
    /// never render it (the avatar stays available at /avatar/:seed and in
    /// the single-deployment detail).
    #[serde(default)]
    slim: Option<String>,
}

/// Strip the heavyweight avatar from a card when `slim` was requested.
fn slim_card(mut card: serde_json::Value, slim: bool) -> serde_json::Value {
    if slim {
        if let Some(obj) = card.as_object_mut() {
            obj.remove("image");
        }
    }
    card
}

/// Public tier — safe to hand anyone. No owner, no sandbox_id, no internals.
#[derive(Serialize)]
struct PublicDeployment {
    seal_id: SealId,
    agent_id: Option<AgentId>,
    /// Present only for MINTED rows: ownership is chain-public once the
    /// agent exists (ERC-721 ownerOf), so withholding it here was privacy
    /// theater. Unminted rows keep it withheld — nothing is on chain yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<Address>,
    /// Present only for MINTED rows (same gate as `owner`): the agent's
    /// on-chain signing address, chain-public via getAgentSeal once the
    /// agent exists. Lets listing consumers spot agent-owned agents
    /// (an owner that is another listed row's agentSeal) without N×
    /// per-row chain reads. Unminted rows keep it withheld.
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_seal_addr: Option<Address>,
    #[serde(skip_serializing_if = "Option::is_none")]
    framework: Option<String>,
    agent_card: serde_json::Value,
    phase: DeploymentPhase,
    created_at: DateTime<Utc>,
}

impl From<Deployment> for PublicDeployment {
    fn from(d: Deployment) -> Self {
        Self {
            seal_id: d.seal_id,
            owner: d.agent_id.is_some().then_some(d.owner),
            agent_seal_addr: d.agent_id.is_some().then_some(d.agent_seal_addr),
            agent_id: d.agent_id,
            framework: d.framework,
            agent_card: d.agent_card,
            phase: d.phase,
            created_at: d.created_at,
        }
    }
}

/// Owner tier — returned only to a signature-proven owner, for their own rows.
/// Public fields + the operational detail the owner/dashboard actually uses.
/// Still omits the provision-binding material and the unused fields.
#[derive(Serialize)]
struct OwnerDeployment {
    seal_id: SealId,
    agent_id: Option<AgentId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    framework: Option<String>,
    agent_card: serde_json::Value,
    phase: DeploymentPhase,
    created_at: DateTime<Utc>,
    owner: Address,
    agent_seal_addr: Address,
    agent_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_id: Option<String>,
    storage_stage: StageStatus,
    mint_stage: StageStatus,
    container_stage: StageStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    provisioned_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_provision_error: Option<String>,
    /// The current container's last `/status` report (`level`, `reason`,
    /// `at`): `phase` shows a `warning` as running, so this is where a
    /// running agent that cannot do its work shows.
    #[serde(skip_serializing_if = "Option::is_none")]
    container_status: Option<ContainerStatus>,
    /// The release that asks this agent to move to a newer image, and by
    /// when (`ATTESTOR_RELEASES_FILE`); absent when its image is current.
    #[serde(skip_serializing_if = "Option::is_none")]
    migrate: Option<MigrationNotice>,
    // Deliberately no `settings`: the owner's configuration document is
    // served by `GET /settings` alone, which proves the caller is the LIVE
    // on-chain owner. This tier authenticates against the `owner` query
    // parameter matched to the indexed column, which lags a transfer — good
    // enough for stage bookkeeping, not for the owner's own document.
}

impl From<Deployment> for OwnerDeployment {
    fn from(d: Deployment) -> Self {
        Self {
            seal_id: d.seal_id,
            agent_id: d.agent_id,
            framework: d.framework.clone(),
            agent_card: d.agent_card,
            phase: d.phase,
            created_at: d.created_at,
            owner: d.owner,
            agent_seal_addr: d.agent_seal_addr,
            agent_uri: d.agent_uri,
            sandbox_id: d.sandbox_id,
            storage_stage: d.storage_stage,
            mint_stage: d.mint_stage,
            container_stage: d.container_stage,
            provisioned_at: d.provisioned_at,
            last_provision_error: d.last_provision_error,
            container_status: d.container_status,
            migrate: None,
        }
    }
}

pub async fn handle(
    State(state): State<AppState>,
    Query(p): Query<Params>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    if p.owner.is_some() && p.operator.is_some() {
        return Err(ApiError::bad_request("pass owner or operator, not both"));
    }
    let account = match (&p.owner, &p.operator) {
        (Some(owner), None) => Some((owner, false)),
        (None, Some(operator)) => Some((operator, true)),
        _ => None,
    };
    match account {
        Some((account_str, operator)) => {
            let account: Address = account_str.parse().map_err(|_| {
                ApiError::bad_request(if operator {
                    "operator must be 0x-prefixed 20-byte hex"
                } else {
                    "owner must be 0x-prefixed 20-byte hex"
                })
            })?;
            if !operator {
                if let Some(presented) = super::lifecycle_auth::presented_delegation(&headers)? {
                    let rows = delegation_scoped_rows(&state, &presented, account).await?;
                    let slim = matches!(p.slim.as_deref(), Some("1" | "true"));
                    let dtos: Vec<OwnerDeployment> = rows
                        .into_iter()
                        .map(OwnerDeployment::from)
                        .map(|mut d| {
                            d.agent_card = slim_card(d.agent_card, slim);
                            d
                        })
                        .collect();
                    return Ok(Json(serde_json::to_value(dtos).map_err(|e| {
                        anyhow::anyhow!("serialize owner deployments: {e}")
                    })?));
                }
            }
            verify_owner_auth(&state, &headers, account)?;
            let rows = if operator {
                attestor_shared::auth::operator::operated_deployments(
                    state.chain.as_ref(),
                    state.crypto.as_ref(),
                    state.deployments.as_ref(),
                    state.delegations.as_ref(),
                    state.cfg.chain_id,
                    state.cfg.agentic_id_addr,
                    account,
                    attestor_shared::auth::operator::route::DEPLOYMENTS,
                )
                .await
                .map_err(super::lifecycle_auth::runtime_authorization_error)?
            } else {
                state.deployments.list_by_owner(account).await?
            };
            let slim = matches!(p.slim.as_deref(), Some("1" | "true"));
            let releases = releases::load(&state.cfg.releases_file);
            let now = Utc::now();
            let dtos: Vec<OwnerDeployment> = rows
                .into_iter()
                .map(|d| {
                    let migrate = d
                        .container_record
                        .as_ref()
                        .and_then(|r| releases::migration_for(&releases, r.image_hash, now));
                    OwnerDeployment {
                        migrate,
                        ..OwnerDeployment::from(d)
                    }
                })
                .map(|mut d| {
                    d.agent_card = slim_card(d.agent_card, slim);
                    d
                })
                .collect();
            Ok(Json(serde_json::to_value(dtos).map_err(|e| {
                anyhow::anyhow!("serialize owner deployments: {e}")
            })?))
        }
        None => {
            let rows = state.deployments.list_all().await?;
            let slim = matches!(p.slim.as_deref(), Some("1" | "true"));
            let dtos: Vec<PublicDeployment> = rows
                .into_iter()
                .map(PublicDeployment::from)
                .map(|mut d| {
                    d.agent_card = slim_card(d.agent_card, slim);
                    d
                })
                .collect();
            Ok(Json(serde_json::to_value(dtos).map_err(|e| {
                anyhow::anyhow!("serialize public deployments: {e}")
            })?))
        }
    }
}

/// Verify the caller controls `<owner>` (an owner, or an operator for
/// `?operator=`) via an EIP-191 signature over `0GDeployments:<owner>:<ts>`
/// carried in the X-Auth-* headers. Read-only, self-scoped, so the message
/// is domain-tagged + timestamped but not audience-bound (a replay only
/// re-lists the same account's own rows).
async fn delegation_scoped_rows(
    state: &AppState,
    presented: &attestor_shared::auth::delegation::PresentedDelegation,
    account: Address,
) -> ApiResult<Vec<Deployment>> {
    let record = &presented.record;
    attestor_shared::auth::delegation::verify_delegation_signature(
        record,
        &presented.signature,
        state.cfg.chain_id,
        state.cfg.agentic_id_addr,
    )
    .map_err(|e| ApiError::unauthorized(format!("delegation: {e}")))?;
    let revoked = state
        .delegations
        .is_revoked(record.owner, &record.kind, record.issued_at, record.id)
        .await?;
    attestor_shared::auth::delegation::check_delegation_listing(
        record,
        record.holder,
        account,
        super::lifecycle_auth::owner_since_of_record(state, record).await?,
        attestor_shared::auth::operator::route::DEPLOYMENTS.as_str(),
        chrono::Utc::now().timestamp(),
        |id| id == record.id && revoked,
    )
    .map_err(|e| ApiError::unauthorized(format!("delegation: {e}")))?;
    let all = state.deployments.list_by_owner(account).await?;
    let in_scope = if record.agents.is_empty() {
        all
    } else {
        all.into_iter()
            .filter(|d| {
                record
                    .agents
                    .iter()
                    .any(|a| a.parse().map(|s: SealId| s == d.seal_id).unwrap_or(false))
            })
            .collect()
    };
    state
        .delegations
        .record_seen(record, &presented.signature, chrono::Utc::now())
        .await?;
    Ok(in_scope)
}

fn verify_owner_auth(state: &AppState, headers: &HeaderMap, owner: Address) -> ApiResult<()> {
    let msg = headers
        .get("X-Auth-Message")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing X-Auth-Message"))?;
    let sig_hex = headers
        .get("X-Auth-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing X-Auth-Signature"))?;

    let parts: Vec<&str> = msg.splitn(3, ':').collect();
    if parts.len() != 3 || parts[0] != "0GDeployments" {
        return Err(ApiError::bad_request(
            "X-Auth-Message must be \"0GDeployments:<owner>:<ts>\"",
        ));
    }
    let msg_owner: Address = parts[1]
        .parse()
        .map_err(|_| ApiError::bad_request("bad owner in X-Auth-Message"))?;
    if msg_owner != owner {
        return Err(ApiError::unauthorized(
            "address in message != query address",
        ));
    }
    let ts: i64 = parts[2]
        .parse()
        .map_err(|_| ApiError::bad_request("bad timestamp in X-Auth-Message"))?;
    let now = Utc::now().timestamp();
    if (now - ts).abs() > AUTH_WINDOW_SECS {
        return Err(ApiError::unauthorized(
            "stale or future X-Auth-Message timestamp",
        ));
    }

    let sig = hex::decode(sig_hex.trim_start_matches("0x"))
        .map_err(|_| ApiError::bad_request("X-Auth-Signature must be hex"))?;
    let digest = eip191_digest(msg.as_bytes());
    let recovered = state
        .crypto
        .recover_signer(&digest, &sig)
        .map_err(|e| ApiError::unauthorized(format!("signature recover failed: {e}")))?;
    if recovered != owner {
        return Err(ApiError::unauthorized("signer is not the owner"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use attestor_shared::{Deployment, DeploymentPhase, StageStatus};
    use chrono::Utc;

    fn row(minted: bool) -> Deployment {
        let now = Utc::now();
        Deployment {
            seal_id: alloy::primitives::B256::from([7u8; 32]),
            agent_seal_addr: Address::from([1u8; 20]),
            owner: Address::from([2u8; 20]),
            agent_id: minted.then(|| alloy::primitives::U256::from(42u64)),
            agent_uri: String::new(),
            agent_card: serde_json::json!({}),
            i_data: Vec::new(),
            framework: Some("0g-harness".into()),
            clone_params: None,
            phase: DeploymentPhase::Deploying,
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            last_provision_error: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn public_tier_owner_only_when_minted() {
        // Ownership is chain-public once minted (ownerOf); before mint it is
        // withheld — the ONLY genuinely private case (review #154 F4/F9).
        let minted = serde_json::to_value(PublicDeployment::from(row(true))).unwrap();
        assert!(minted.get("owner").is_some(), "minted rows expose owner");
        assert_eq!(minted["framework"], "0g-harness");
        let unminted = serde_json::to_value(PublicDeployment::from(row(false))).unwrap();
        assert!(
            unminted.get("owner").is_none(),
            "unminted rows withhold owner"
        );
    }

    #[test]
    fn public_tier_agent_seal_only_when_minted() {
        // Same gate as `owner`: the agentSeal address is chain-public via
        // getAgentSeal once minted (#183-c4 — lets listings show agent-owned
        // agents without per-row chain reads); before mint nothing is on
        // chain, so it is withheld. The VALUE is asserted, not just presence
        // — `then_some(d.owner)` (a copy-paste of the owner line) would pass
        // an is_some() check while leaking the wrong address.
        let minted = serde_json::to_value(PublicDeployment::from(row(true))).unwrap();
        // serde serializes Address lowercase ({:#x}, not EIP-55 to_string) —
        // compare against the same form so the assertion holds for addresses
        // that actually contain a–f letters.
        let expect = format!("{:#x}", Address::from([1u8; 20]));
        assert_eq!(
            minted.get("agent_seal_addr").and_then(|v| v.as_str()),
            Some(expect.as_str()),
            "minted rows expose agent_seal_addr — the deployment's seal, not the owner"
        );
        let unminted = serde_json::to_value(PublicDeployment::from(row(false))).unwrap();
        assert!(
            unminted.get("agent_seal_addr").is_none(),
            "unminted rows withhold agent_seal_addr"
        );
    }

    #[test]
    fn no_tier_of_this_listing_carries_the_settings_document() {
        // Not even the owner tier: it authenticates against the `owner`
        // QUERY parameter matched to the indexed column, which lags a
        // transfer. The document is served by `GET /settings` alone, gated
        // on the live on-chain owner.
        let mut d = row(true);
        d.settings = Some(serde_json::json!({"model": "the-owners-business"}));
        let owner_tier = serde_json::to_value(OwnerDeployment::from(d.clone())).unwrap();
        assert!(owner_tier.get("settings").is_none());
        let public_tier = serde_json::to_value(PublicDeployment::from(d)).unwrap();
        assert!(public_tier.get("settings").is_none());
    }

    #[test]
    fn the_owner_tier_carries_the_last_container_status() {
        // A warning shows as phase running; the owner reads why here. The
        // public listing keeps omitting container detail.
        let mut d = row(true);
        d.container_status = Some(ContainerStatus {
            level: attestor_shared::ContainerReportStatus::Warning,
            reason: Some("owner settings unusable".into()),
            at: Utc::now(),
        });
        let owner_tier = serde_json::to_value(OwnerDeployment::from(d.clone())).unwrap();
        assert_eq!(owner_tier["container_status"]["level"], "warning");
        assert_eq!(
            owner_tier["container_status"]["reason"],
            "owner settings unusable"
        );
        assert!(owner_tier["container_status"]["at"].is_string());
        let public_tier = serde_json::to_value(PublicDeployment::from(d)).unwrap();
        assert!(public_tier.get("container_status").is_none());
        let none = serde_json::to_value(OwnerDeployment::from(row(true))).unwrap();
        assert!(none.get("container_status").is_none());
    }
}
