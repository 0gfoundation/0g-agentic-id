//! Job handlers. Worker core logic.

use alloy::primitives::{Address, Bytes, B256};
use attestor_shared::auth::operator::{
    authorize_runtime, create_permission, revalidate_runtime_principal, validate_operator_snapshot,
    LifecyclePermission, OperatorVersionMismatch, RuntimeAuthorizationError, RuntimePrincipal,
};
use attestor_shared::commits::{version_of, LAST_SAVE_WITHIN_SECS};
use attestor_shared::{
    agent_card::{build_agent_card, AgentCardInputs},
    auth::delegation::PresentedDelegation,
    auth::status::NOT_RESUMABLE,
    credentials_repo::CredentialRepo,
    data_key,
    oss::OssClient,
    runtime_creates::{PendingRuntimeCreate, RuntimeCreateRepo},
    sandbox::{envelope_names_sandbox, SandboxError, NOT_CURRENT_SANDBOX},
    traits::{IdentitySettled, SandboxAtRest, FIRST_REPORT_SECS, RESUME_NOT_STARTED},
    AbandonedStages, AgentId, AgentSealKeyPair, ChainClient, CloneFromParams, CloneRetryParams, Config,
    CryptoModule, Deployment, DeploymentRepo, EventBus, IDataArtifact, IDataInput, IntelligentData,
    JobCloneAuth, JobId, JobPayload, JobQueue, MintParams, ReapCause, ReapedJob, ReceiptSummary,
    SandboxClient, SandboxEnvelope, SealId, StageStatus, StorageClient, StorageRoot,
    TransactionOutcome, WsEvent,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::sync::Arc;

/// Wall-clock window for the container to complete `/provision` after
/// `sandbox.create` returns. Past this, the worker sweep flips the
/// deployment's container_stage to Failed so the UI can surface a
/// recovery affordance instead of a stuck spinner. 5 min comfortably
/// covers cold image pull + bootstrap; tweak via env if real workloads
/// regularly exceed it.
pub(crate) const PROVISION_TIMEOUT: ChronoDuration = ChronoDuration::minutes(5);

/// How long a deploy's container waits for the owner's credential set when
/// the deploy says one follows (`await_credentials`), at the most: the SDK
/// stores the model key there right after the deploy is accepted, which
/// takes a few seconds, and a container created at once boots before it.
pub(crate) const AWAIT_CREDENTIALS: std::time::Duration = std::time::Duration::from_secs(60);

/// How long the container still waits once the mint is done. The worker
/// runs one job at a time, so a set that never comes holds every other
/// job for no longer than the mint plus this.
pub(crate) const AFTER_MINT_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

const MINT_UNRESOLVED_AFTER: ChronoDuration = ChronoDuration::minutes(10);
const RETRY_RECEIPT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
const DROPPED_MINT: &str = "the chain dropped its mint transaction; retry the deploy";
const AT_REST_RETRY: std::time::Duration = std::time::Duration::from_secs(60);
const NEVER_STORED: &str =
    "its data was never stored and no copy is left; create the agent again";
const NOT_IN_STORAGE: &str = "its data is not in storage now and no copy is left; \
     try again later, or create the agent again";
const NOTHING_TO_MINT: &str = "nothing is left to mint it from; create the agent again";
const OWNER_FINISHES: &str = "its deploy did not finish, and only its owner's wallet can finish it";
pub(crate) const CHAIN_SILENT: &str = "the chain did not answer; sign it again";
pub(crate) const NOT_FINISHED: &str = "the attestor could not finish it; sign it again";
pub(crate) const CHANGED_MEANWHILE: &str = "the agent's owner or operators changed while it was under way; \
     look at the agent and try again";

#[derive(Clone)]
pub struct Ctx {
    pub cfg: Config,
    pub crypto: Arc<dyn CryptoModule>,
    pub chain: Arc<dyn ChainClient>,
    pub storage: Arc<dyn StorageClient>,
    pub sandbox: Arc<dyn SandboxClient>,
    pub deployments: Arc<dyn DeploymentRepo>,
    pub events: Arc<dyn EventBus>,

    /// OSS client for AgentCard uploads. Required — deploy fails if
    /// not configured (no more placeholder URIs).
    pub oss: Arc<OssClient>,

    /// The owners' credential sets: a deploy's container may wait for one.
    pub credentials: Arc<dyn CredentialRepo>,
    pub runtime_creates: Arc<dyn RuntimeCreateRepo>,
    pub delegations: Arc<dyn attestor_shared::auth::delegation_store::DelegationRepo>,
    /// Where a sandbox was bought: the public address of a placed sandbox
    /// comes from its placement, not from the proxy address.
    pub placements: Arc<dyn attestor_shared::broker::PlacementRepo>,
    /// The router itself: the pass of lost creates and the sweep ask it
    /// which way a sandbox is paid on.
    pub ways: Arc<attestor_shared::sandbox_ways::SandboxWays>,
    /// The notes of creates whose answer nobody here has seen yet.
    pub notes: Arc<dyn attestor_shared::placements::CreateNotes>,
    /// What the placements table answers about its payers.
    pub placement_queries: Arc<dyn attestor_shared::placements::PlacementsQuery>,
}

/// A chain read that got no answer in three attempts.
pub(crate) struct ChainSilent;

impl std::fmt::Debug for ChainSilent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChainSilent")
    }
}

impl std::fmt::Display for ChainSilent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(CHAIN_SILENT)
    }
}

impl std::error::Error for ChainSilent {}

/// Makes a chain read again after 1 s and after 3 s more. A revert is an
/// answer and is not repeated.
async fn chain_kept_trying<T, F, Fut>(mut read: F) -> anyhow::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<T>>,
{
    for pause in [
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(3),
    ] {
        if !pause.is_zero() {
            tokio::time::sleep(pause).await;
        }
        match read().await {
            Ok(value) => return Ok(value),
            Err(error) => {
                if attestor_shared::chain::is_execution_revert_answer(&error) {
                    return Err(error);
                }
                tracing::warn!(%error, "a chain read got no answer; it is made again");
            }
        }
    }
    Err(anyhow::Error::new(ChainSilent))
}

async fn owner_of_kept_trying(
    ctx: &Ctx,
    agent: AgentId,
) -> anyhow::Result<alloy::primitives::Address> {
    chain_kept_trying(|| ctx.chain.owner_of(agent)).await
}

/// Owner jobs arrive through the authenticated, encrypted queue. Delegated
/// work additionally binds its original signature to an agent and grant
/// revision, rechecked here so revoke/regrant cannot revive queued work.
async fn authorize_lifecycle_job(
    ctx: &Ctx,
    seal: SealId,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
    delegation: Option<(
        alloy::primitives::Address,
        alloy::primitives::B256,
    )>,
    for_the_rows_sandbox: bool,
) -> anyhow::Result<(RuntimePrincipal, Option<PresentedDelegation>)> {
    let d = ctx
        .deployments
        .get(seal)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unknown runtime deployment"))?;
    let owner = match d.agent_id {
        Some(agent) => owner_of_kept_trying(ctx, agent).await?,
        None => d.owner,
    };
    if owner == envelope.wallet_address {
        return Ok((
            RuntimePrincipal {
                owner,
                actor: envelope.wallet_address,
                operator_version: None,
            },
            None,
        ));
    }
    let grant_attempt = authorize_runtime(
        ctx.chain.as_ref(),
        ctx.crypto.as_ref(),
        ctx.deployments.as_ref(),
        ctx.delegations.as_ref(),
        ctx.cfg.chain_id,
        ctx.cfg.agentic_id_addr,
        &d,
        owner,
        envelope,
        permission,
        0,
        None,
        false,
        for_the_rows_sandbox,
    )
    .await;
    let (principal, presented) = match grant_attempt {
        Ok(principal) => (principal, None),
        Err(grant_error) => {
            let mut by_record = None;
            let mut record_error = None;
            if matches!(
                permission,
                LifecyclePermission::Resume | LifecyclePermission::Stop
            ) {
                if let Some(presented) =
                    session_record_candidates(ctx, &d, envelope, delegation).await?
                {
                    match authorize_runtime(
                        ctx.chain.as_ref(),
                        ctx.crypto.as_ref(),
                        ctx.deployments.as_ref(),
                        ctx.delegations.as_ref(),
                        ctx.cfg.chain_id,
                        ctx.cfg.agentic_id_addr,
                        &d,
                        owner,
                        envelope,
                        permission,
                        attestor_shared::credentials_repo::epoch_time_backfilled(
                            ctx.chain.as_ref(),
                            ctx.credentials.as_ref(),
                            d.seal_id,
                        )
                        .await?,
                        Some(&presented),
                        false,
                        for_the_rows_sandbox,
                    )
                    .await
                    {
                        Ok(principal) => by_record = Some((principal, presented)),
                        Err(error) => record_error = Some(error),
                    }
                }
            }
            match by_record {
                Some((principal, presented)) => (principal, Some(presented)),
                None => return Err(record_error.unwrap_or(grant_error).into()),
            }
        }
    };
    if matches!(
        permission,
        LifecyclePermission::Provision | LifecyclePermission::Recreate
    ) {
        let message = attestor_shared::sandbox::verify_envelope(envelope, ctx.crypto.as_ref())?;
        validate_operator_snapshot(&ctx.cfg, d.framework.as_deref(), &message.payload)?;
    }
    Ok((principal, presented))
}

async fn authorize_job(
    ctx: &Ctx,
    seal: SealId,
    envelope: &SandboxEnvelope,
    permission: LifecyclePermission,
) -> anyhow::Result<RuntimePrincipal> {
    let (principal, _) = authorize_lifecycle_job(ctx, seal, envelope, permission, None, false).await?;
    Ok(principal)
}

async fn session_record_candidates(
    ctx: &Ctx,
    d: &Deployment,
    envelope: &SandboxEnvelope,
    delegation: Option<(
        alloy::primitives::Address,
        alloy::primitives::B256,
    )>,
) -> anyhow::Result<Option<attestor_shared::auth::delegation::PresentedDelegation>> {
    let actor = envelope.wallet_address;
    if actor == d.owner {
        return Ok(None);
    }
    let seen: Vec<attestor_shared::auth::delegation_store::SeenDelegation> = match delegation {
        Some((owner, id)) => ctx.delegations.get(owner, id).await?.into_iter().collect(),
        None => ctx
            .delegations
            .by_holder_for_agent(actor, d.seal_id)
            .await?,
    };
    for row in seen {
        let record = attestor_shared::auth::delegation::DelegationWire {
            owner: row.owner,
            holder: row.holder,
            kind: row.kind.clone(),
            agents: row.agents.clone(),
            permissions: row.permissions.clone(),
            issued_at: row.issued_at,
            expires_at: row.expires_at,
            id: row.id,
        };
        if let Ok(()) = attestor_shared::auth::delegation::verify_delegation_signature(
            &record,
            &row.signature,
            ctx.cfg.chain_id,
            ctx.cfg.agentic_id_addr,
        ) {
            return Ok(Some(
                attestor_shared::auth::delegation::PresentedDelegation {
                    record,
                    signature: row.signature,
                },
            ));
        }
    }
    Ok(None)
}

async fn prepare_runtime_boot(
    ctx: &Ctx,
    seal: SealId,
    ticket: Option<[u8; 32]>,
    principal: RuntimePrincipal,
) -> anyhow::Result<Option<i64>> {
    match principal.operator_version {
        Some(version) => {
            ctx.deployments
                .prepare_operator_boot(seal, ticket, principal.owner, principal.actor, version)
                .await
        }
        None => {
            ctx.deployments
                .prepare_status_boot(seal, ticket, principal.owner)
                .await
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum CreateBindError {
    #[error("{0}")]
    Denied(anyhow::Error),
    #[error("{0}")]
    Unavailable(anyhow::Error),
    #[error("{0}")]
    Unjournaled(anyhow::Error),
}

impl CreateBindError {
    fn dependency(error: anyhow::Error) -> Self {
        Self::Unavailable(error)
    }
}

/// The revocation fence: a stop, reset or grant change moved the boot
/// generation while a create was in flight, so the new sandbox is retired
/// instead of bound.
const AUTHORIZATION_CHANGED_DURING_CREATE: &str = "sandbox authorization changed during create";

/// Whether a failed job ended at the revocation fence — the expected outcome
/// when the owner stops, resets or changes the grant during a create, not a
/// fault.
pub fn is_revoked_during_create(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<CreateBindError>(),
            Some(CreateBindError::Denied(inner))
                if inner.to_string() == AUTHORIZATION_CHANGED_DURING_CREATE
        )
    })
}

async fn try_bind_created_runtime(
    ctx: &Ctx,
    result: &PendingRuntimeCreate,
) -> Result<(), CreateBindError> {
    let deployment = ctx
        .deployments
        .get(result.seal_id)
        .await
        .map_err(CreateBindError::dependency)?
        .ok_or_else(|| CreateBindError::Denied(anyhow::anyhow!("unknown runtime deployment")))?;
    let boot = ctx
        .deployments
        .boot_authorization(result.seal_id)
        .await
        .map_err(CreateBindError::dependency)?;
    // A commit acknowledgement can be lost. A later stop may even have
    // changed the generation; a response already mapped to this same physical
    // sandbox must never be deleted as an unbound create.
    if deployment.sandbox_id.as_deref() == Some(result.sandbox_id.as_str())
        && boot
            .as_ref()
            .is_some_and(|boot| boot.sandbox_id.as_deref() == Some(result.sandbox_id.as_str()))
    {
        return Ok(());
    }
    if !boot
        .as_ref()
        .is_some_and(|boot| boot.enabled && boot.generation == result.generation)
    {
        return Err(CreateBindError::Denied(anyhow::anyhow!(
            AUTHORIZATION_CHANGED_DURING_CREATE
        )));
    }
    let principal = RuntimePrincipal {
        owner: result.owner,
        actor: result.actor,
        operator_version: result.operator_version,
    };
    revalidate_runtime_principal(
        ctx.chain.as_ref(),
        ctx.crypto.as_ref(),
        ctx.deployments.as_ref(),
        ctx.cfg.chain_id,
        ctx.cfg.agentic_id_addr,
        &deployment,
        &principal,
    )
    .await
    .map_err(|error| match error {
        RuntimeAuthorizationError::Denied(error) => CreateBindError::Denied(error),
        RuntimeAuthorizationError::Refused(words) => {
            CreateBindError::Denied(anyhow::anyhow!(words))
        }
        error => CreateBindError::Unavailable(error.into()),
    })?;
    if result.operator_version.is_some() && result.container_pubkey.is_none() {
        return Err(CreateBindError::Denied(anyhow::anyhow!(
            "provider did not return the created container's certificate"
        )));
    }
    let bound = ctx
        .deployments
        .bind_runtime_sandbox(
            result.seal_id,
            result.sandbox_id.clone(),
            result.generation,
            result.container_pubkey.clone(),
        )
        .await
        .map_err(CreateBindError::dependency)?;
    if !bound {
        return Err(CreateBindError::Denied(anyhow::anyhow!(
            AUTHORIZATION_CHANGED_DURING_CREATE
        )));
    }
    Ok(())
}

async fn bind_created_runtime(
    ctx: &Ctx,
    seal: SealId,
    principal: RuntimePrincipal,
    response: &attestor_shared::SandboxCreateResponse,
    generation: i64,
    old_sandbox_id: Option<&str>,
) -> anyhow::Result<()> {
    let old_sandbox_id = old_sandbox_id.map(str::to_owned);
    let result = PendingRuntimeCreate {
        seal_id: seal,
        generation,
        sandbox_id: response.id.clone(),
        container_pubkey: response.container_pubkey.clone(),
        owner: principal.owner,
        actor: principal.actor,
        operator_version: principal.operator_version,
        old_sandbox_id,
    };
    // Save the accepted response before any extra chain reads. This outbox
    // permits recovery without resending the paid create or its consumed nonce.
    let mut last = None;
    for attempt in 0..3u32 {
        let persist = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ctx.runtime_creates.record(&result),
        )
        .await;
        match persist {
            Ok(Ok(())) => {
                last = None;
                break;
            }
            Ok(Err(error)) => last = Some(error),
            Err(error) => last = Some(error.into()),
        }
        if attempt < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(250 << attempt)).await;
        }
    }
    if let Some(error) = last {
        tracing::error!(?seal, sandbox_id=%response.id, generation, error=%error,
            "paid create could not be journaled; preserving provider resource for recovery");
        return Err(
            CreateBindError::Unjournaled(error.context("persist accepted create result")).into(),
        );
    }
    for attempt in 0..3u32 {
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            try_bind_created_runtime(ctx, &result),
        )
        .await;
        let outcome = match outcome {
            Ok(result) => result,
            Err(error) => Err(CreateBindError::Unavailable(error.into())),
        };
        match outcome {
            Ok(()) => return Ok(()),
            Err(CreateBindError::Denied(error)) => {
                return Err(CreateBindError::Denied(error).into());
            }
            Err(error) if attempt == 2 => return Err(error.into()),
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(250 << attempt)).await,
        }
    }
    unreachable!()
}

fn binding_is_unavailable(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<CreateBindError>(),
        Some(CreateBindError::Unavailable(_) | CreateBindError::Unjournaled(_))
    )
}

fn create_recovery_warning(error: &anyhow::Error, sandbox: &str) -> String {
    if matches!(
        error.downcast_ref::<CreateBindError>(),
        Some(CreateBindError::Unjournaled(_))
    ) {
        format!("sandbox {sandbox} was created, but its recovery record could not be saved; attestor admin intervention is required")
    } else {
        "sandbox created; dependency unavailable, binding recovery pending".into()
    }
}

async fn acknowledge_created_runtime(
    ctx: &Ctx,
    seal: SealId,
    generation: i64,
    sandbox: &str,
) -> bool {
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        ctx.runtime_creates.complete_key(seal, generation, sandbox),
    )
    .await
    {
        Ok(Ok(())) => true,
        Ok(Err(error)) => {
            tracing::warn!(?seal, error=%error, "create acknowledgement deferred");
            false
        }
        Err(error) => {
            tracing::warn!(?seal, error=%error, "create acknowledgement timed out");
            false
        }
    }
}

async fn complete_denied_create(ctx: &Ctx, seal: SealId, generation: i64, sandbox: &str) {
    acknowledge_created_runtime(ctx, seal, generation, sandbox).await;
}

pub async fn recover_created_runtimes(ctx: &Ctx) -> anyhow::Result<usize> {
    let mut recovered = 0;
    for result in ctx.runtime_creates.pending().await? {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ctx.runtime_creates.mark_attempt(&result),
        )
        .await??;
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            try_bind_created_runtime(ctx, &result),
        )
        .await;
        match outcome {
            Ok(Ok(())) => {
                if let Some(old) = result
                    .old_sandbox_id
                    .as_deref()
                    .filter(|old| !old.is_empty() && *old != result.sandbox_id)
                {
                    ctx.deployments
                        .enqueue_operator_teardown(result.seal_id, old)
                        .await?;
                }
                if let Some(deployment) = ctx.deployments.get(result.seal_id).await? {
                    // Identity finalization remains the deploy/retry job's
                    // responsibility; recovery does not submit a second URI tx.
                    let current = ctx.deployments.boot_authorization(result.seal_id).await?;
                    if deployment.sandbox_id.as_deref() == Some(result.sandbox_id.as_str())
                        && current
                            .as_ref()
                            .is_some_and(|boot| boot.generation == result.generation)
                        && !deployment.agent_uri.is_empty()
                    {
                        if let Err(error) =
                            refresh_agent_card_url(ctx, result.seal_id, &result.sandbox_id).await
                        {
                            tracing::warn!(seal_id=?result.seal_id, error=%error, "deferred create card refresh skipped");
                        }
                    }
                }
                if acknowledge_created_runtime(
                    ctx,
                    result.seal_id,
                    result.generation,
                    &result.sandbox_id,
                )
                .await
                {
                    recovered += 1;
                }
            }
            Ok(Err(CreateBindError::Denied(error))) => {
                let _ = ctx
                    .deployments
                    .transition_runtime(
                        result.seal_id,
                        result.old_sandbox_id.as_deref(),
                        Some(result.generation),
                        StageStatus::Failed {
                            at: Utc::now(),
                            reason: format!("deferred create denied: {error}"),
                        },
                        None,
                        None,
                    )
                    .await;
                // A changed authority/generation is a real denial; an outage
                // is not. Never delete a result now mapped to a current boot.
                cleanup_unbound_runtime(ctx, result.seal_id, &result.sandbox_id).await?;
                acknowledge_created_runtime(
                    ctx,
                    result.seal_id,
                    result.generation,
                    &result.sandbox_id,
                )
                .await;
                tracing::info!(seal_id=?result.seal_id, error=%error, "denied deferred create retired");
            }
            Ok(Err(CreateBindError::Unavailable(error) | CreateBindError::Unjournaled(error))) => {
                tracing::warn!(seal_id=?result.seal_id,
                error=%error, "accepted create remains pending after dependency failure")
            }
            Err(error) => {
                tracing::warn!(seal_id=?result.seal_id, error=%error, "accepted create recovery timed out")
            }
        }
    }
    Ok(recovered)
}

async fn cleanup_unbound_runtime(ctx: &Ctx, seal: SealId, sandbox: &str) -> anyhow::Result<()> {
    if ctx
        .deployments
        .get(seal)
        .await?
        .and_then(|d| d.sandbox_id)
        .as_deref()
        == Some(sandbox)
    {
        return Ok(());
    }
    let queued = ctx
        .deployments
        .enqueue_operator_teardown(seal, sandbox)
        .await;
    match ctx.sandbox.admin_delete(sandbox).await {
        Ok(()) => {
            if queued.is_ok() {
                ctx.deployments
                    .complete_operator_teardown(seal, sandbox)
                    .await?;
            }
            Ok(())
        }
        Err(e) => {
            queued?;
            tracing::warn!(?seal, %sandbox, error = %e, "unbound sandbox cleanup persisted for retry");
            Ok(())
        }
    }
}

pub async fn reap_operator_teardowns(ctx: &Ctx) -> anyhow::Result<usize> {
    settle_identities(ctx).await;
    match ctx.deployments.arm_missing_deadlines(Utc::now()).await {
        Ok(armed) => {
            for seal_id in armed {
                tracing::warn!(?seal_id, "a start had no deadline; it has one from now on");
            }
        }
        Err(e) => tracing::warn!(error = %e, "arming missing deadlines failed"),
    }
    let pending = ctx.deployments.pending_operator_teardowns().await?;
    reap(ctx, pending).await
}

async fn settle_identities(ctx: &Ctx) {
    match ctx.deployments.settle_identities().await {
        Ok(settled) => {
            for (seal_id, how) in settled {
                match how {
                    IdentitySettled::Proven => {
                        tracing::info!(?seal_id, "identity stages corrected by what the row proves")
                    }
                    IdentitySettled::Retired => tracing::warn!(
                        ?seal_id,
                        "a failed deploy still held a sandbox that never ran; queued for deletion"
                    ),
                }
                if let Err(e) = publish_row_state(ctx, seal_id).await {
                    tracing::warn!(?seal_id, error = %e, "publish of a settled identity failed");
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "settling identities failed"),
    }
}

pub async fn reconcile_with_chain(ctx: &Ctx) {
    let before = Utc::now() - MINT_UNRESOLVED_AFTER;
    match ctx.deployments.unresolved_mints(before).await {
        Ok(unresolved) => {
            for (seal_id, tx_hash) in unresolved {
                if let Err(e) = resolve_old_mint(ctx, seal_id, tx_hash).await {
                    tracing::warn!(?seal_id, error = %e, "an unresolved mint could not be looked up");
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "reading unresolved mints failed"),
    }
    match ctx.deployments.unpublished_cards(before).await {
        Ok(unpublished) => {
            for seal_id in unpublished {
                if let Err(e) = publish_card(ctx, seal_id).await {
                    tracing::warn!(?seal_id, error = %e, "a missing card could not be published");
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "reading unpublished cards failed"),
    }
}

async fn publish_card(ctx: &Ctx, seal_id: SealId) -> anyhow::Result<()> {
    let d = load(ctx, seal_id).await?;
    let (name, description, image) = match d.clone_params {
        Some(recipe) => (recipe.name, recipe.description, recipe.image),
        None => read_stub_card(&d.agent_card)?,
    };
    run_phase2(ctx, seal_id, &name, &description, image.as_deref()).await
}

async fn resolve_old_mint(ctx: &Ctx, seal_id: SealId, tx_hash: Option<B256>) -> anyhow::Result<()> {
    if let Some(agent_id) = ctx.chain.get_agent_id_by_seal_id(seal_id).await? {
        return record_minted(ctx, seal_id, agent_id).await;
    }
    let outcome = match tx_hash {
        Some(tx_hash) => ctx.chain.transaction_outcome(tx_hash).await?,
        None => TransactionOutcome::Unknown,
    };
    match outcome {
        TransactionOutcome::Pending => Ok(()),
        TransactionOutcome::Unknown => {
            close_mint(ctx, seal_id, tx_hash, DROPPED_MINT.to_string()).await
        }
        TransactionOutcome::Mined(receipt) => settle_mined_mint(ctx, seal_id, tx_hash, receipt)
            .await
            .map(|_| ()),
    }
}

async fn close_mint(
    ctx: &Ctx,
    seal_id: SealId,
    tx_hash: Option<B256>,
    reason: String,
) -> anyhow::Result<()> {
    let failed = StageStatus::Failed {
        at: Utc::now(),
        reason: reason.clone(),
    };
    if ctx.deployments.close_mint(seal_id, tx_hash, failed).await? {
        ctx.events
            .publish(WsEvent::MintFailed { seal_id, reason })
            .await?;
    }
    Ok(())
}

async fn settle_mined_mint(
    ctx: &Ctx,
    seal_id: SealId,
    on_the_row: Option<B256>,
    receipt: ReceiptSummary,
) -> anyhow::Result<Option<String>> {
    let minted = match (receipt.success, receipt.agent_id) {
        (true, Some(agent_id)) => Some(agent_id),
        _ => ctx.chain.get_agent_id_by_seal_id(seal_id).await?,
    };
    if let Some(agent_id) = minted {
        record_minted(ctx, seal_id, agent_id).await?;
        return Ok(None);
    }
    let reason = if receipt.success {
        format!(
            "mint tx mined but no Registered event in receipt {:?} \
             (likely wrong contract address)",
            receipt.tx_hash
        )
    } else {
        format!("mint tx reverted: {:?}", receipt.tx_hash)
    };
    close_mint(ctx, seal_id, on_the_row, reason.clone()).await?;
    Ok(Some(reason))
}

pub async fn stop_unjudged_sandboxes<H, F>(ctx: &Ctx, healthz_ok: H)
where
    H: Fn((String, Option<std::collections::BTreeMap<u16, String>>)) -> F,
    F: std::future::Future<Output = bool>,
{
    let mut left = loop {
        match ctx.deployments.sandboxes_at_rest().await {
            Ok(rows) => break rows,
            Err(e) => {
                tracing::warn!(error = %e, "reading the sandboxes at rest failed; trying again");
                tokio::time::sleep(AT_REST_RETRY).await;
            }
        }
    };
    tracing::info!(count = left.len(), "checking the sandboxes that no pass looks at");
    while !left.is_empty() {
        let mut again = Vec::new();
        for row in left {
            if may_still_report(&row) {
                again.push(row);
            } else if let Err(e) = judge_at_rest(ctx, &row, &healthz_ok).await {
                tracing::warn!(seal_id = ?row.seal_id, sandbox_id = %row.sandbox_id, error = %e, "a sandbox at rest could not be judged; trying again later");
                again.push(row);
            }
        }
        left = again;
        if !left.is_empty() {
            tokio::time::sleep(AT_REST_RETRY).await;
        }
    }
}

fn may_still_report(row: &SandboxAtRest) -> bool {
    row.is_boot_on && row.changed_at > Utc::now() - ChronoDuration::seconds(FIRST_REPORT_SECS)
}

async fn judge_at_rest<H, F>(ctx: &Ctx, row: &SandboxAtRest, healthz_ok: &H) -> anyhow::Result<()>
where
    H: Fn((String, Option<std::collections::BTreeMap<u16, String>>)) -> F,
    F: std::future::Future<Output = bool>,
{
    let view = provider_view(ctx, row.seal_id, Some(&row.sandbox_id)).await;
    anyhow::ensure!(
        !matches!(view, ProviderView::Unknown),
        "the provider could not be read"
    );
    let runs = matches!(
        view,
        ProviderView::Running | ProviderView::StartPending | ProviderView::StartStuck
    );
    if runs && !row.has_ticket {
        let urls = ctx
            .placements
            .get(&row.sandbox_id)
            .await?
            .map(|placement| placement.preview_urls);
        if healthz_ok((row.sandbox_id.clone(), urls)).await {
            tracing::info!(seal_id = ?row.seal_id, sandbox_id = %row.sandbox_id, "an agent from before AgentDNA 0.4 still answers; left alone");
            return Ok(());
        }
    }
    if !is_still_at_rest(ctx, row).await? {
        return Ok(());
    }
    if runs {
        ctx.sandbox.stop_as_app(row.seal_id, &row.sandbox_id).await?;
        tracing::warn!(seal_id = ?row.seal_id, sandbox_id = %row.sandbox_id, stage = %row.stage, "stopped a sandbox that no pass looks at");
    }
    if row.stage != "confirmed" {
        return Ok(());
    }
    let (at, stopped) = (Utc::now(), "its start was no longer authorized".to_string());
    let stage = match view {
        ProviderView::Missing => StageStatus::Failed {
            at,
            reason: "the sandbox is gone".into(),
        },
        ProviderView::Broken => StageStatus::Failed {
            at,
            reason: "sandbox error".into(),
        },
        _ => StageStatus::Stopped {
            at,
            reason: stopped,
        },
    };
    if ctx
        .deployments
        .set_container_stage_if(row.seal_id, &row.sandbox_id, "confirmed", None, stage)
        .await?
    {
        publish_row_state(ctx, row.seal_id).await?;
    }
    Ok(())
}

async fn is_still_at_rest(ctx: &Ctx, row: &SandboxAtRest) -> anyhow::Result<bool> {
    let Some(d) = ctx.deployments.get(row.seal_id).await? else {
        return Ok(false);
    };
    if d.container_stage.state_tag() != row.stage
        || d.sandbox_id.as_deref() != Some(row.sandbox_id.as_str())
    {
        return Ok(false);
    }
    if row.stage != "confirmed" {
        return Ok(true);
    }
    let boot = ctx.deployments.boot_authorization(row.seal_id).await?;
    Ok(boot.is_some_and(|b| !b.enabled))
}

async fn fail_mint(ctx: &Ctx, seal_id: SealId, reason: String) -> anyhow::Result<()> {
    ctx.deployments
        .set_mint_stage(
            seal_id,
            StageStatus::Failed {
                at: Utc::now(),
                reason: reason.clone(),
            },
        )
        .await?;
    ctx.events
        .publish(WsEvent::MintFailed { seal_id, reason })
        .await
}

async fn reap_teardowns_of(ctx: &Ctx, seal_id: SealId) {
    let reaped = match ctx.deployments.pending_operator_teardowns().await {
        Ok(pending) => reap(ctx, pending.into_iter().filter(|(seal, _)| *seal == seal_id).collect()).await,
        Err(e) => Err(e),
    };
    if let Err(e) = reaped {
        tracing::warn!(?seal_id, error = %e, "sandbox cleanup left to the reaper");
    }
}

async fn is_still_stopping(ctx: &Ctx, seal: SealId, sandbox: &str) -> anyhow::Result<bool> {
    let is_waited_for = ctx
        .deployments
        .teardown_was_told_within(seal, sandbox, LAST_SAVE_WITHIN_SECS)
        .await?;
    if !is_waited_for {
        return Ok(false);
    }
    Ok(match ctx.sandbox.get_sandbox(sandbox).await {
        Ok(Some(info)) => !matches!(
            info.state.as_str(),
            "stopped" | "archiving" | "archived" | "error" | "build_failed" | "destroying" | "destroyed"
        ),
        Ok(None) => false,
        Err(_) => true,
    })
}

async fn delete_once_stopped(ctx: Ctx, seal: SealId, sandbox: String) {
    while is_still_stopping(&ctx, seal, &sandbox).await.unwrap_or(false) {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    reap_teardowns_of(&ctx, seal).await;
}

async fn reap(ctx: &Ctx, pending: Vec<(SealId, String)>) -> anyhow::Result<usize> {
    let mut removed = 0;
    for (seal, sandbox) in pending {
        let bound = ctx
            .deployments
            .get(seal)
            .await?
            .and_then(|d| d.sandbox_id)
            .as_deref()
            == Some(sandbox.as_str());
        if bound {
            tracing::warn!(?seal, %sandbox, "operator cleanup target is currently bound; refusing to delete");
            continue;
        }
        if ctx.deployments.teardown_is_to_stop_first(seal, &sandbox).await? {
            match ctx.sandbox.stop_as_app(seal, &sandbox).await {
                Ok(()) => {
                    ctx.deployments
                        .teardown_was_told_to_stop(seal, &sandbox)
                        .await?;
                    tracing::info!(?seal, %sandbox, "operator cleanup: the sandbox stops and saves; it is deleted in the next round");
                    continue;
                }
                Err(e) => {
                    tracing::warn!(?seal, %sandbox, error = %e, "operator cleanup: the sandbox could not be told to stop; it is deleted as it is")
                }
            }
        }
        if is_still_stopping(ctx, seal, &sandbox).await? {
            continue;
        }
        match ctx.sandbox.admin_delete(&sandbox).await {
            Ok(()) => {
                ctx.deployments
                    .complete_operator_teardown(seal, &sandbox)
                    .await?;
                tracing::info!(?seal, %sandbox, "operator cleanup: sandbox deleted");
                removed += 1;
            }
            Err(e) => {
                let stopped = ctx.sandbox.stop_as_app(seal, &sandbox).await;
                tracing::warn!(?seal, %sandbox, error = %e, stopped = stopped.is_ok(), "operator cleanup deferred; will retry")
            }
        }
    }
    Ok(removed)
}

/// Refuse an owner's start or stop whose envelope names a sandbox other than
/// `sandbox_id`, the deployment's, before the job writes anything: the
/// provider would act on the named sandbox while the stage, the boot ticket
/// and the status binding follow the deployment's.
async fn refuse_other_sandbox(
    ctx: &Ctx,
    seal_id: SealId,
    verb: &str,
    envelope: &SandboxEnvelope,
    sandbox_id: Option<&str>,
) -> anyhow::Result<()> {
    if envelope_names_sandbox(envelope, sandbox_id) {
        return Ok(());
    }
    tracing::warn!(
        ?seal_id,
        ?sandbox_id,
        "lifecycle: the envelope names another sandbox than the deployment's; not relaying it"
    );
    tell_refused_by(
        ctx.deployments.as_ref(),
        ctx.events.as_ref(),
        seal_id,
        verb,
        NOT_CURRENT_SANDBOX,
    )
    .await?;
    anyhow::bail!(NOT_CURRENT_SANDBOX)
}

/// The row's text of a request that did nothing, and the same words for
/// whoever listens to the agent's events. A row that cannot be written is
/// the caller's error to carry: the refusal is not lost.
pub(crate) async fn tell_refused_by(
    deployments: &dyn attestor_shared::DeploymentRepo,
    events: &dyn EventBus,
    seal_id: SealId,
    verb: &str,
    reason: &str,
) -> anyhow::Result<()> {
    let words = format!("{verb} refused: {reason}");
    let written = deployments
        .record_provision_error(seal_id, words.clone(), false, None)
        .await;
    if let Err(e) = events
        .publish(WsEvent::ContainerWarning {
            seal_id,
            reason: words,
        })
        .await
    {
        tracing::warn!(?seal_id, error = %e, "publishing a refusal failed");
    }
    written.map(drop)
}

/// Whether a request arrived twice: its first copy tells, this one stays
/// silent.
pub(crate) fn is_used_already(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .to_string()
            .contains(attestor_shared::sandbox_ways::USED_ALREADY)
    })
}

/// A create response without a certificate for this seal leaves nothing to
/// bind the first provision to, so that provision is refused. Say why now.
fn warn_uncertified_create(seal_id: SealId, resp: &attestor_shared::SandboxCreateResponse) {
    if resp.container_pubkey.is_none() {
        tracing::warn!(
            ?seal_id,
            sandbox_id = %resp.id,
            "sandbox create response carries no container certificate for this seal; its first provision will be refused"
        );
    }
}

/// A stop of `acted_on` whose write into the row missed. When the row names
/// another sandbox by now, that one runs on and nobody would be told: so the
/// stop says it and fails. Otherwise whoever wrote the row told already.
async fn stop_missed_the_row(
    ctx: &Ctx,
    seal_id: SealId,
    acted_on: Option<&str>,
) -> anyhow::Result<()> {
    let row = ctx.deployments.get(seal_id).await?;
    let now_on = row
        .as_ref()
        .and_then(|d| d.sandbox_id.as_deref())
        .filter(|id| !id.is_empty());
    if now_on.is_none() || now_on == acted_on {
        return publish_row_state(ctx, seal_id).await;
    }
    tell_refused_by(
        ctx.deployments.as_ref(),
        ctx.events.as_ref(),
        seal_id,
        "stop",
        CHANGED_MEANWHILE,
    )
    .await?;
    anyhow::bail!(CHANGED_MEANWHILE)
}

pub(crate) use attestor_shared::sandbox::ProviderView;

async fn publish_row_state(ctx: &Ctx, seal_id: SealId) -> anyhow::Result<()> {
    let Some(d) = ctx.deployments.get(seal_id).await? else {
        return Ok(());
    };
    let event = match &d.container_stage {
        StageStatus::Stopped { reason, .. } => WsEvent::ContainerStopped {
            seal_id,
            reason: reason.clone(),
        },
        StageStatus::Failed { reason, .. } => WsEvent::ContainerFailed {
            seal_id,
            reason: reason.clone(),
        },
        StageStatus::Confirmed { .. } => WsEvent::ContainerRunning { seal_id },
        StageStatus::Submitted { .. } => WsEvent::ContainerStarting { seal_id },
        StageStatus::NotStarted => WsEvent::PhaseChanged {
            seal_id,
            phase: d.phase,
        },
    };
    ctx.events.publish(event).await?;
    Ok(())
}

async fn provider_view(ctx: &Ctx, seal_id: SealId, sandbox_id: Option<&str>) -> ProviderView {
    let Some(sb) = sandbox_id.filter(|s| !s.is_empty()) else {
        return ProviderView::Unknown;
    };
    match ctx.sandbox.get_sandbox(sb).await {
        Ok(Some(info)) => {
            let view = ProviderView::of(&info.state, info.desired_state.as_deref());
            tracing::info!(
                ?seal_id,
                sandbox_id = %sb,
                state = %info.state,
                desired_state = ?info.desired_state,
                ?view,
                "provider sandbox state"
            );
            view
        }
        Ok(None) => ProviderView::Missing,
        Err(e) => {
            tracing::warn!(?seal_id, sandbox_id = %sb, error = %e, "get_sandbox failed");
            ProviderView::Unknown
        }
    }
}

const NO_ROOM_TO_CREATE: &str = "the sandbox provider has no room for another sandbox right now — stopping one of your running agents can make room, or try again later";
const NO_ROOM_TO_START: &str = "the sandbox provider has no room to start this sandbox right now, and its files are kept — stopping one of your running agents can make room, or start it again later";
const PROVIDER_DISK_FULL: &str = "the sandbox provider's disk is nearly full and it takes no new sandboxes right now — try again later";

/// What a create's failure tells its owner, and whether trying again is
/// all it takes: the broker's words for a broker's refusal, the deposit
/// provider's own classification for everything else.
pub(crate) fn create_failure_reason(
    error: &anyhow::Error,
    balance_again: &str,
    fail_prefix: &str,
) -> (bool, String) {
    if let Some(broker) = error.downcast_ref::<attestor_shared::broker::BrokerError>() {
        return (broker.is_transient(), broker.sentence());
    }
    let refusal = error.downcast_ref::<SandboxError>();
    let transient = refusal.is_some_and(SandboxError::is_transient);
    let reason = if refusal.is_some_and(SandboxError::has_no_room) {
        NO_ROOM_TO_CREATE.to_string()
    } else if refusal.is_some_and(SandboxError::has_a_full_disk) {
        PROVIDER_DISK_FULL.to_string()
    } else if transient && error.to_string().to_lowercase().contains("balance") {
        format!(
            "insufficient sandbox balance — run `deposit` (prepaid sandbox balance, NOT /topup which funds agent gas), then {balance_again}"
        )
    } else if transient {
        "sandbox temporarily unavailable — try bring online again in a moment".to_string()
    } else {
        format!("{fail_prefix}: {error}")
    };
    (
        transient,
        attestor_shared::without_addresses(&reason),
    )
}

/// What a failed start, stop or reset may carry into the row: only
/// sentences that were written for people. Everything else names hosts of
/// this attestor, and everybody can read the row, so it reads
/// [`NOT_FINISHED`] and the whole error stays in the log.
pub(crate) fn row_words(error: &anyhow::Error) -> String {
    let words = row_words_of(error);
    if words != format!("{error:#}") {
        tracing::warn!(error = ?format!("{error:#}"), words = %words, "the row carries only the sentence; the whole error is here");
    }
    words
}

fn row_words_of(error: &anyhow::Error) -> String {
    if let Some(refusal) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<attestor_shared::sandbox_ways::Refused>())
    {
        return refusal.to_string();
    }
    if let Some(auth) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<RuntimeAuthorizationError>())
    {
        return match auth {
            RuntimeAuthorizationError::Refused(words) => (*words).to_string(),
            RuntimeAuthorizationError::ChainUnavailable(_) => CHAIN_SILENT.into(),
            RuntimeAuthorizationError::TooManyRecords
            | RuntimeAuthorizationError::BadEnvelopeRequest(_) => auth.to_string(),
            RuntimeAuthorizationError::Denied(inner)
                if inner
                    .chain()
                    .any(|cause| cause.is::<OperatorVersionMismatch>()) =>
            {
                attestor_shared::auth::operator::OPERATOR_AUTHORIZATION_RENEWED.into()
            }
            RuntimeAuthorizationError::Denied(_) | RuntimeAuthorizationError::StoreUnavailable(_) => {
                NOT_FINISHED.into()
            }
        };
    }
    if let Some(answer) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<attestor_shared::broker::BrokerError>())
    {
        return answer.sentence();
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<attestor_shared::broker::NoAnswer>().is_some())
    {
        return attestor_shared::broker::NO_ANSWER.into();
    }
    if error
        .downcast_ref::<attestor_shared::broker::BrokerAway>()
        .is_some()
    {
        return attestor_shared::sandbox_ways::BROKER_UNAVAILABLE.into();
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<ChainSilent>().is_some())
    {
        return CHAIN_SILENT.into();
    }
    if attestor_shared::chain::is_execution_revert_answer(error) {
        return error.to_string();
    }
    if let Some(&words) = error.downcast_ref::<&'static str>() {
        return match words {
            attestor_shared::sandbox::NOT_CURRENT_SANDBOX | CHANGED_MEANWHILE | OWNER_FINISHES => {
                words.to_string()
            }
            _ => NOT_FINISHED.into(),
        };
    }
    match error
        .chain()
        .find_map(|cause| cause.downcast_ref::<SandboxError>())
    {
        Some(answer) if answer.status.is_some() => error.to_string(),
        Some(answer)
            if answer.message
                == attestor_shared::sandbox::ENVELOPE_TARGETS_ANOTHER_PROVIDER =>
        {
            attestor_shared::sandbox::ENVELOPE_TARGETS_ANOTHER_PROVIDER.into()
        }
        _ => NOT_FINISHED.into(),
    }
}

/// Whether the broker did not send a start because a stop had been asked for
/// after it.
fn was_stopped_since(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<attestor_shared::broker::BrokerError>()
        .is_some_and(|refused| refused.code == "stopped_since")
}

/// Whether a reset's create certainly made nothing: the broker answered
/// below 500 or refused in its own words with 503, the deposit provider said
/// that it has no room or a full disk, or the request never left. A 503
/// without such a word may come from a gateway on the way.
fn nothing_was_created(error: &anyhow::Error) -> bool {
    use attestor_shared::broker::{BrokerError, NeverLeft};
    if error.downcast_ref::<NeverLeft>().is_some() {
        return true;
    }
    if let Some(broker) = error.downcast_ref::<BrokerError>() {
        return broker.status < 500
            || broker.status == 503
                && matches!(
                    broker.code.as_str(),
                    "create_failed" | "account_unavailable" | "registry_unavailable"
                );
    }
    error
        .downcast_ref::<SandboxError>()
        .is_some_and(|refusal| refusal.status.is_none() || refusal.has_no_room() || refusal.has_a_full_disk())
}

/// §6: a reset that nobody took gives the old sandbox its boot back — when
/// the old boot held its ticket for the row's old sandbox, for the same
/// owner, and the old sandbox is not gone or broken. Whoever of owner and
/// operators had started it, it comes back as theirs. `Some(reason)`: given
/// back, the row says so.
pub(crate) async fn give_back_the_boot(
    ctx: &Ctx,
    seal_id: SealId,
    failed_generation: i64,
    old_boot: Option<&attestor_shared::auth::status::BootAuthorization>,
    old_sandbox: Option<&str>,
    owner: Address,
    reason: &str,
) -> anyhow::Result<Option<String>> {
    let Some(boot) = old_boot else {
        return Ok(None);
    };
    let Some(old) = old_sandbox.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !boot.holds_current_ticket(Some(old)) || boot.owner != Some(owner) {
        return Ok(None);
    }
    let view = provider_view(ctx, seal_id, Some(old)).await;
    if matches!(view, ProviderView::Missing | ProviderView::Broken) {
        return Ok(None);
    }
    let refused = format!("reset refused: {reason}");
    let given = ctx
        .deployments
        .give_back_boot(seal_id, failed_generation, boot, &refused)
        .await?;
    Ok(given.then_some(refused))
}

/// A reset that cannot stop the old sandbox fails rather than discard it
/// online, and a sandbox bought through the broker also tells its owner
/// why, as a container warning.
async fn refuse_recreate_without_stopping(
    ctx: &Ctx,
    seal_id: SealId,
    error: &anyhow::Error,
) -> anyhow::Error {
    let words = row_words(error);
    let _ = tell_refused_by(
        ctx.deployments.as_ref(),
        ctx.events.as_ref(),
        seal_id,
        "reset",
        &words,
    )
    .await;
    anyhow::anyhow!("sandbox recreate could not stop the old sandbox: {words}")
}

/// Owner-facing remediation for a resume that did not start.
#[derive(Debug, PartialEq, Eq)]
struct ResumeFailure {
    hint: String,
    /// The cause clears on its own, so the job itself succeeds.
    transient: bool,
}

impl ResumeFailure {
    fn of(hint: impl Into<String>, transient: bool) -> Self {
        Self {
            hint: hint.into(),
            transient,
        }
    }
}

/// Whether no start can bring this sandbox back: it is gone or broken, or it
/// has crashed and the provider refuses to start it.
fn is_lost(e: &anyhow::Error, view: &ProviderView) -> bool {
    match view {
        ProviderView::Missing | ProviderView::Broken => true,
        ProviderView::Crashed => {
            if let Some(broker) = e.downcast_ref::<attestor_shared::broker::BrokerError>() {
                broker.status == 400 && broker.code != "bad_request" && !broker.is_transient()
            } else {
                e.downcast_ref::<SandboxError>()
                    .is_some_and(|se| se.status == Some(400) && !se.is_transient())
            }
        }
        _ => false,
    }
}

fn classify_resume_failure(e: &anyhow::Error, view: &ProviderView) -> ResumeFailure {
    const UNAVAILABLE: &str = "sandbox temporarily unavailable — resume again in a moment";
    let broker_says_gone = e
        .downcast_ref::<attestor_shared::broker::BrokerError>()
        .is_some_and(|broker| broker.status == 404 && broker.code == "not_found");
    if is_lost(e, view) || broker_says_gone {
        return ResumeFailure::of(
            "the sandbox no longer exists or is broken — bring the agent online or reset it to create a new one",
            false,
        );
    }
    if let Some(broker) = e.downcast_ref::<attestor_shared::broker::BrokerError>() {
        return ResumeFailure::of(broker.sentence(), broker.is_transient());
    }
    let Some(se) = e.downcast_ref::<SandboxError>() else {
        return ResumeFailure::of(UNAVAILABLE, true);
    };
    match se.status {
        None => {
            if let Some(refusal) = e
                .chain()
                .find_map(|cause| cause.downcast_ref::<attestor_shared::sandbox_ways::Refused>())
            {
                return ResumeFailure::of(refusal.to_string(), false);
            }
            ResumeFailure::of(
                "the signed resume request was rejected before it was sent — refresh, then resume again with a fresh signature",
                false,
            )
        }
        Some(402) if se.message.to_lowercase().contains("acknowledg") => ResumeFailure::of(
            "sandbox provider not acknowledged — acknowledge it again (SDK `ack()`), then resume",
            false,
        ),
        Some(402) => ResumeFailure::of(
            "insufficient sandbox balance — run `deposit` (prepaid sandbox balance, NOT /topup which funds agent gas), then resume",
            true,
        ),
        Some(401) => ResumeFailure::of(
            "the signed resume request expired or was already used — resume again with a fresh signature",
            false,
        ),
        Some(403) => ResumeFailure::of(
            "the sandbox provider refused the request — resume again, and reset the agent if it persists",
            false,
        ),
        Some(_) if se.has_no_room() => ResumeFailure::of(NO_ROOM_TO_START, true),
        Some(_) if se.is_transient() => ResumeFailure::of(UNAVAILABLE, true),
        Some(_) => ResumeFailure::of(
            "could not resume the sandbox — resume again, or reset the agent",
            false,
        ),
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{job}; its open stages could not be settled: {settle}")]
struct Unsettled {
    job: String,
    settle: String,
}

pub fn is_unsettled(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| cause.is::<Unsettled>())
}

struct BestEffortEvents(Arc<dyn EventBus>);

#[async_trait::async_trait]
impl EventBus for BestEffortEvents {
    async fn publish(&self, event: WsEvent) -> anyhow::Result<()> {
        if let Err(e) = self.0.publish(event).await {
            tracing::warn!(error = %e, "an event was not published");
        }
        Ok(())
    }
    async fn subscribe(
        &self,
        seal_id: SealId,
    ) -> anyhow::Result<attestor_shared::traits::EventSubscription> {
        self.0.subscribe(seal_id).await
    }
}

pub async fn run(ctx: &Ctx, payload: JobPayload) -> anyhow::Result<()> {
    let ctx = &Ctx {
        events: Arc::new(BestEffortEvents(ctx.events.clone())),
        ..ctx.clone()
    };
    let seal_id = payload.seal_id();
    let begins_identity = matches!(
        payload,
        JobPayload::Deploy { .. } | JobPayload::Clone { .. }
    );
    let verb = match payload {
        JobPayload::SandboxStart { .. } => Some("start"),
        JobPayload::SandboxStop { .. } => Some("stop"),
        JobPayload::SandboxRecreate { .. } => Some("reset"),
        _ => None,
    };
    let before = match verb {
        Some(_) => match read_last_word(ctx, seal_id).await {
            Ok(word) => word,
            Err(read) => {
                return Err(Unsettled {
                    job: "the row could not be read before the request ran".into(),
                    settle: format!("{read:#}"),
                }
                .into())
            }
        },
        None => None,
    };
    let done = run_job(ctx, payload).await;
    match (done, verb) {
        (Err(e), _) if begins_identity => Err(settled_failure(ctx, seal_id, e).await),
        (Err(e), Some(verb)) => {
            let after = match read_last_word(ctx, seal_id).await {
                Ok(word) => word,
                Err(read) => {
                    return Err(Unsettled {
                        job: format!("{e:#}"),
                        settle: format!("{read:#}"),
                    }
                    .into())
                }
            };
            if after == before {
                if let Err(write) = tell_what_was_not_told(ctx, seal_id, verb, &e).await {
                    return Err(Unsettled {
                        job: format!("{e:#}"),
                        settle: format!("{write:#}"),
                    }
                    .into());
                }
            }
            Err(e)
        }
        (done, _) => done,
    }
}

/// What the agent's row says about its last request. A request that fails
/// and leaves this as it was has told its owner nothing. The stage counts
/// only where it settled: a running report that refreshes `container_stage`
/// must not swallow a refusal.
async fn read_last_word(
    ctx: &Ctx,
    seal_id: SealId,
) -> anyhow::Result<
    Option<(
        Option<serde_json::Value>,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
    )>,
> {
    let Some(d) = ctx.deployments.get(seal_id).await? else {
        return Ok(None);
    };
    let stage = match &d.container_stage {
        StageStatus::Failed { .. } | StageStatus::Stopped { .. } => {
            serde_json::to_value(&d.container_stage).ok()
        }
        _ => None,
    };
    let said_by_a_provision = d.last_provision_error == d.last_provision_refusal;
    Ok(Some((
        stage,
        d.last_provision_error.filter(|_| !said_by_a_provision),
        d.last_provision_error_at.filter(|_| !said_by_a_provision),
    )))
}

async fn tell_what_was_not_told(ctx: &Ctx, seal_id: SealId, verb: &str, e: &anyhow::Error) -> anyhow::Result<()> {
    let Some(words) = words_of(e) else {
        tracing::warn!(?seal_id, verb, error = %e, "refused, and only logged");
        return Ok(());
    };
    tell_refused_by(
        ctx.deployments.as_ref(),
        ctx.events.as_ref(),
        seal_id,
        verb,
        &words,
    )
    .await
}

/// The words for a failure that nobody has told yet. `None`: the first copy
/// of the request tells, or its signer has nothing to do with the agent any
/// more. Only texts written for people are handed on: the others can name
/// hosts of this attestor, and everybody can read the row.
pub(crate) fn words_of(e: &anyhow::Error) -> Option<String> {
    if is_used_already(e) {
        return None;
    }
    let authorization_was_renewed = |refusal: &RuntimeAuthorizationError| {
        matches!(refusal, RuntimeAuthorizationError::Denied(inner)
            if inner.chain().any(|cause| cause.is::<OperatorVersionMismatch>()))
    };
    if e.downcast_ref::<RuntimeAuthorizationError>()
        .is_some_and(|refusal| {
            matches!(refusal, RuntimeAuthorizationError::Denied(_)) && !authorization_was_renewed(refusal)
        })
    {
        return None;
    }
    Some(attestor_shared::without_addresses(&row_words(e)))
}

async fn settled_failure(ctx: &Ctx, seal_id: SealId, e: anyhow::Error) -> anyhow::Error {
    match settle_open_stages(
        ctx.deployments.as_ref(),
        ctx.events.as_ref(),
        seal_id,
        true,
        attestor_shared::without_addresses(&format!("{e:#}")),
    )
    .await
    {
        Ok(_) => e,
        Err(settle) => Unsettled {
            job: format!("{e:#}"),
            settle: format!("{settle:#}"),
        }
        .into(),
    }
}

async fn run_job(ctx: &Ctx, payload: JobPayload) -> anyhow::Result<()> {
    match payload {
        JobPayload::Deploy {
            seal_id,
            owner,
            i_data,
            name,
            description,
            image,
            sandbox_envelope,
            await_credentials,
        } => {
            handle_deploy(
                ctx,
                seal_id,
                owner,
                i_data,
                name,
                description,
                image,
                sandbox_envelope,
                await_credentials,
            )
            .await
        }
        JobPayload::SandboxStart {
            seal_id,
            sandbox_envelope,
            delegation,
        } => {
            let (principal, presented) = authorize_lifecycle_job(
                ctx,
                seal_id,
                &sandbox_envelope,
                LifecyclePermission::Resume,
                delegation,
                false,
            )
            .await?;
            let deployment = ctx.deployments.get(seal_id).await?;
            let sandbox_id = deployment.as_ref().and_then(|d| d.sandbox_id.clone());
            match deployment.as_ref().map(|d| &d.container_stage) {
                // A start or create is in flight; the provision deadline fails
                // it if the container never comes up.
                Some(StageStatus::Submitted { .. }) => {
                    tracing::info!(
                        ?seal_id,
                        "sandbox start: a start is already in flight, noop"
                    );
                    let _ = ctx.deployments.clear_start_seen_at(seal_id).await;
                    return Ok(());
                }
                // The provider can stop or archive a sandbox on its own and the
                // attestor only learns of it at the heartbeat sweep, so a
                // running stage alone does not make a resume a no-op.
                Some(StageStatus::Confirmed { .. }) => {
                    let view = provider_view(ctx, seal_id, sandbox_id.as_deref()).await;
                    if matches!(
                        view,
                        ProviderView::Running
                            | ProviderView::StartPending
                            | ProviderView::StartStuck
                            | ProviderView::Unknown
                    ) {
                        tracing::info!(
                            ?seal_id,
                            ?view,
                            "sandbox start: container already in target state, noop"
                        );
                        let _ = ctx.deployments.clear_start_seen_at(seal_id).await;
                        return Ok(());
                    }
                    tracing::warn!(
                        ?seal_id,
                        ?view,
                        "sandbox start: stage is stale, provider reports the sandbox not running; starting it"
                    );
                }
                _ => {}
            }
            // The provider starts the sandbox the envelope names, and all of
            // the bookkeeping below is for the deployment's sandbox. /start
            // refuses an envelope for another one; the row can change after
            // that check, so it is repeated before anything is written.
            refuse_other_sandbox(
                ctx,
                seal_id,
                "start",
                &sandbox_envelope,
                sandbox_id.as_deref(),
            )
            .await?;
            // Only the sandbox created under the agent's current boot ticket
            // can provision against this attestor; /start refuses the others,
            // and this keeps a job that slipped past it (or a reset that
            // failed after it was queued) from starting a container that can
            // only go offline.
            let boot = ctx.deployments.boot_authorization(seal_id).await?;
            let is_resumable = boot
                .as_ref()
                .is_some_and(|b| sandbox_id.is_some() && b.holds_current_ticket(sandbox_id.as_deref()));
            if is_resumable && !deployment.as_ref().is_some_and(is_complete) {
                let is_owner = presented.is_none() && principal.actor == principal.owner;
                let finished = if is_owner {
                    try_complete_identity(ctx, seal_id, Vec::new()).await.map(|_| ())
                } else {
                    Err(anyhow::anyhow!(OWNER_FINISHES))
                };
                if let Err(e) = finished {
                    tell_refused_by(
                        ctx.deployments.as_ref(),
                        ctx.events.as_ref(),
                        seal_id,
                        "start",
                        &format!("{e:#}"),
                    )
                    .await?;
                    return Err(e);
                }
            }
            let generation = match (sandbox_id.as_deref(), boot) {
                (Some(sandbox), Some(boot)) if boot.holds_current_ticket(Some(sandbox)) => {
                    match principal.operator_version {
                        Some(version) => {
                            ctx.deployments
                                .prepare_operator_resume(
                                    seal_id,
                                    sandbox,
                                    boot.generation,
                                    principal.owner,
                                    principal.actor,
                                    version,
                                )
                                .await?
                        }
                        None => {
                            ctx.deployments
                                .prepare_status_resume(
                                    seal_id,
                                    sandbox,
                                    boot.generation,
                                    principal.owner,
                                )
                                .await?
                        }
                    }
                }
                _ => None,
            };
            if generation.is_none() {
                tracing::warn!(
                    ?seal_id,
                    "sandbox start: the sandbox does not hold the current boot ticket; not starting it"
                );
                let _ = ctx.deployments.clear_start_seen_at(seal_id).await;
                tell_refused_by(
                    ctx.deployments.as_ref(),
                    ctx.events.as_ref(),
                    seal_id,
                    "start",
                    NOT_RESUMABLE,
                )
                .await?;
                anyhow::bail!(NOT_RESUMABLE);
            }
            // Publish the pending stage before start can invoke provisioning;
            // a fast Running callback must never be demoted after start returns.
            anyhow::ensure!(
                ctx.deployments
                    .transition_runtime(
                        seal_id,
                        sandbox_id.as_deref(),
                        generation,
                        StageStatus::Submitted {
                            tx_hash: None,
                            at: Utc::now(),
                        },
                        Some(Utc::now() + PROVISION_TIMEOUT),
                        Some(RESUME_NOT_STARTED.into()),
                    )
                    .await?,
                CHANGED_MEANWHILE
            );
            ctx.events
                .publish(WsEvent::ContainerStarting { seal_id })
                .await?;
            let started = match &presented {
                Some(_) => {
                    ctx.sandbox
                        .start_as_app(seal_id, sandbox_id.as_deref().unwrap_or_default())
                        .await
                }
                None => ctx.sandbox.start(seal_id, &sandbox_envelope).await,
            };
            if let Err(e) = started {
                if presented.is_some()
                    && e.downcast_ref::<SandboxError>()
                        .is_some_and(|se| matches!(se.status, Some(401 | 403)))
                {
                    if !ctx
                        .deployments
                        .transition_runtime(
                            seal_id,
                            sandbox_id.as_deref(),
                            generation,
                            StageStatus::Stopped {
                                at: Utc::now(),
                                reason: "sandbox_grant_missing".into(),
                            },
                            None,
                            None,
                        )
                        .await?
                    {
                        return Ok(());
                    }
                    ctx.events
                        .publish(WsEvent::ContainerWarning {
                            seal_id,
                            reason: "sandbox_grant_missing".into(),
                        })
                        .await?;
                    anyhow::bail!("sandbox_grant_missing: {e}");
                }
                // A failed resume never deletes the sandbox: it holds the
                // agent's only container. The provider's state decides whether
                // the start took effect despite the error (e.g. a lost response
                // or a start already under way). A start that a later stop
                // overtook did not, also while the sandbox still runs.
                let view = if was_stopped_since(&e) {
                    ProviderView::Down
                } else {
                    provider_view(ctx, seal_id, sandbox_id.as_deref()).await
                };
                if matches!(
                    view,
                    ProviderView::Running
                        | ProviderView::StartPending
                        | ProviderView::StartStuck
                        | ProviderView::Unknown
                ) {
                    tracing::warn!(?seal_id, error = %e, "sandbox.start errored but the provider reports no state the attestor can act on; keeping Submitted");
                    ctx.deployments
                        .set_provision_timeout_reason(seal_id, Some("resume_not_started".into()))
                        .await?;
                    return Ok(());
                }
                let failure = classify_resume_failure(&e, &view);
                if is_lost(&e, &view) {
                    // No start can bring this sandbox back. Record the agent
                    // offline, as the heartbeat sweep does for a missing
                    // sandbox, so the owner is offered a new container
                    // instead of another resume. Nothing is deleted here.
                    if !ctx
                        .deployments
                        .transition_runtime(
                            seal_id,
                            sandbox_id.as_deref(),
                            generation,
                            StageStatus::Failed {
                                at: Utc::now(),
                                reason: failure.hint.to_string(),
                            },
                            None,
                            None,
                        )
                        .await?
                    {
                        return Ok(());
                    }
                    tracing::warn!(?seal_id, error = %e, ?view, "sandbox.start failed and the sandbox is gone or broken; c=Failed");
                    ctx.events
                        .publish(WsEvent::ContainerFailed {
                            seal_id,
                            reason: failure.hint.to_string(),
                        })
                        .await?;
                    anyhow::bail!("resume not started: {e}");
                }
                if !ctx
                    .deployments
                    .transition_runtime(
                        seal_id,
                        sandbox_id.as_deref(),
                        generation,
                        StageStatus::Stopped {
                            at: Utc::now(),
                            reason: "resume_not_started".into(),
                        },
                        None,
                        None,
                    )
                    .await?
                {
                    return Ok(());
                }
                tracing::warn!(?seal_id, error = %e, transient = failure.transient, "sandbox.start did not take effect; staying Stopped");
                if is_used_already(&e) {
                    tracing::warn!(?seal_id, "sandbox start: the request arrived twice; its first copy tells");
                    anyhow::bail!("{e}");
                }
                tell_refused_by(
                    ctx.deployments.as_ref(),
                    ctx.events.as_ref(),
                    seal_id,
                    "start",
                    &failure.hint,
                )
                .await?;
                if failure.transient {
                    return Ok(());
                }
                anyhow::bail!("resume not started: {e}");
            }
            Ok(())
        }
        JobPayload::SandboxStop {
            seal_id,
            sandbox_envelope,
            delegation,
        } => {
            let deployment = ctx.deployments.get(seal_id).await?;
            let placement = match deployment
                .as_ref()
                .and_then(|d| d.sandbox_id.as_deref())
                .filter(|s| !s.is_empty())
            {
                None => None,
                Some(sb) => ctx.placements.get(sb).await?,
            };
            let rows_sandbox = deployment
                .as_ref()
                .and_then(|d| d.sandbox_id.as_deref())
                .filter(|sb| !sb.is_empty());
            let for_the_rows_sandbox = placement.is_some()
                && rows_sandbox.is_some()
                && !envelope_names_sandbox(&sandbox_envelope, rows_sandbox);
            let (principal, presented) = authorize_lifecycle_job(
                ctx,
                seal_id,
                &sandbox_envelope,
                LifecyclePermission::Stop,
                delegation,
                for_the_rows_sandbox,
            )
            .await?;
            if let Err(e) = ctx.ways.spend_stop(&sandbox_envelope).await {
                if is_used_already(&e) {
                    tracing::warn!(
                        ?seal_id,
                        error = %e,
                        "sandbox stop: the request arrived twice; the first copy tells"
                    );
                }
                return Err(e);
            }
            if placement.is_none() {
                if let Some(d) = &deployment {
                    let view = provider_view(ctx, seal_id, d.sandbox_id.as_deref()).await;
                    if matches!(d.container_stage, StageStatus::Stopped { .. })
                        && matches!(
                            view,
                            ProviderView::Draining | ProviderView::Down | ProviderView::Crashed
                        )
                    {
                        tracing::info!(
                            ?seal_id,
                            stage = ?d.container_stage,
                            ?view,
                            "sandbox stop: container already stopped, noop"
                        );
                        let _ = ctx.deployments.clear_start_seen_at(seal_id).await;
                        publish_row_state(ctx, seal_id).await?;
                        return Ok(());
                    }
                }
            }
            // The provider stops the sandbox the envelope names; the stage
            // written below is the deployment's. Same check as /stop, repeated
            // because the row can change while the job waits.
            if !for_the_rows_sandbox {
                refuse_other_sandbox(
                    ctx,
                    seal_id,
                    "stop",
                    &sandbox_envelope,
                    deployment.as_ref().and_then(|d| d.sandbox_id.as_deref()),
                )
                .await?;
            }
            let sandbox_id = deployment.as_ref().and_then(|d| d.sandbox_id.clone());
            // A stop can finish a disabled or pre-ticket boot too. Capture
            // its actual row revision so the completion cannot affect a newer
            // boot, while still recording the provider's successful stop.
            let generation = ctx.deployments.runtime_generation(seal_id).await?;
            let expected_tag = deployment.as_ref().map_or("confirmed", |d| {
                d.container_stage.state_tag()
            });
            let pre_look_sb = placement
                .is_none()
                .then(|| sandbox_id.as_deref().filter(|s| !s.is_empty()))
                .flatten();
            if let Some(sb) = pre_look_sb {
                match ctx.sandbox.get_sandbox(sb).await {
                    Ok(None) => {
                        if !ctx
                            .deployments
                            .set_container_stage_if(
                                seal_id,
                                sb,
                                expected_tag,
                                None,
                                StageStatus::Failed {
                                    at: Utc::now(),
                                    reason: "the sandbox is gone".to_string(),
                                },
                            )
                            .await?
                        {
                            stop_missed_the_row(ctx, seal_id, Some(sb)).await?;
                            return Ok(());
                        }
                        ctx.events
                            .publish(WsEvent::ContainerFailed {
                                seal_id,
                                reason: "the sandbox is gone".to_string(),
                            })
                            .await?;
                        return Ok(());
                    }
                    Ok(Some(info)) => {
                        let view = ProviderView::of(&info.state, info.desired_state.as_deref());
                        match view {
                            ProviderView::Broken => {
                                let reason = format!("sandbox {}", info.state);
                                if !ctx
                                    .deployments
                                    .set_container_stage_if(
                                        seal_id,
                                        sb,
                                        expected_tag,
                                        None,
                                        StageStatus::Failed {
                                            at: Utc::now(),
                                            reason: reason.clone(),
                                        },
                                    )
                                    .await?
                                {
                                    stop_missed_the_row(ctx, seal_id, Some(sb)).await?;
                                    return Ok(());
                                }
                                ctx.events
                                    .publish(WsEvent::ContainerFailed {
                                        seal_id,
                                        reason,
                                    })
                                    .await?;
                                return Ok(());
                            }
                            ProviderView::Down | ProviderView::Draining | ProviderView::Crashed => {
                                let reason = if principal.operator_version.is_some() {
                                    "operator_stop"
                                } else {
                                    "user_stop"
                                }
                                .to_string();
                                if !ctx
                                    .deployments
                                    .complete_runtime_stop(
                                        seal_id,
                                        sandbox_id.as_deref(),
                                        generation,
                                        StageStatus::Stopped {
                                            at: Utc::now(),
                                            reason: reason.clone(),
                                        },
                                    )
                                    .await?
                                {
                                    stop_missed_the_row(ctx, seal_id, Some(sb)).await?;
                                    return Ok(());
                                }
                                ctx.events
                                    .publish(WsEvent::ContainerStopped { seal_id, reason })
                                    .await?;
                                return Ok(());
                            }
                            _ => {}
                        }
                    }
                    Err(_) => {}
                }
            }
            let stopped = if for_the_rows_sandbox {
                ctx.ways
                    .stop_the_row_sandbox(seal_id, rows_sandbox.unwrap_or_default(), &sandbox_envelope)
                    .await
            } else {
                match &presented {
                    Some(_) => {
                        ctx.sandbox
                            .stop_as_app(seal_id, sandbox_id.as_deref().unwrap_or_default())
                            .await
                    }
                    None => ctx.sandbox.stop(seal_id, &sandbox_envelope).await,
                }
            };
            if let Err(e) = stopped {
                let reason = attestor_shared::without_addresses(&row_words(&e));
                if is_used_already(&e) {
                    tracing::warn!(
                        ?seal_id,
                        error = %e,
                        "sandbox stop: the request arrived twice; the first copy tells"
                    );
                    anyhow::bail!(format!("stop refused: {e}"));
                }
                let sandbox_id = deployment.as_ref().and_then(|d| d.sandbox_id.clone());
                let (expected_tag, _row_was_failed) = deployment.as_ref().map_or_else(
                    || ("confirmed", false),
                    |d| {
                        (
                            d.container_stage.state_tag(),
                            matches!(d.container_stage, StageStatus::Failed { .. }),
                        )
                    },
                );
                let (reread_info, view) = match sandbox_id.as_deref().filter(|s| !s.is_empty()) {
                    None => (None, ProviderView::Unknown),
                    Some(sb) => match ctx.sandbox.get_sandbox(sb).await {
                        Ok(None) => (None, ProviderView::Missing),
                        Ok(Some(info)) => {
                            let view = ProviderView::of(&info.state, info.desired_state.as_deref());
                            (Some(info), view)
                        }
                        Err(_) => (None, ProviderView::Unknown),
                    },
                };
                let sb = sandbox_id.clone();
                if matches!(
                    view,
                    ProviderView::Down
                        | ProviderView::Draining
                        | ProviderView::Crashed
                        | ProviderView::Missing
                        | ProviderView::Broken
                ) {
                    let stop_reason = if principal.operator_version.is_some() {
                        "operator_stop"
                    } else {
                        "user_stop"
                    }
                    .to_string();
                    match view {
                        ProviderView::Down | ProviderView::Draining | ProviderView::Crashed => {
                            tracing::info!(
                                ?seal_id,
                                error = %e,
                                "sandbox.stop errored but the provider reports a sandbox that does not run — treating as success"
                            );
                            if !ctx
                                .deployments
                                .complete_runtime_stop(
                                    seal_id,
                                    sandbox_id.as_deref(),
                                    generation,
                                    StageStatus::Stopped {
                                        at: Utc::now(),
                                        reason: stop_reason.clone(),
                                    },
                                )
                                .await?
                            {
                                stop_missed_the_row(ctx, seal_id, sandbox_id.as_deref()).await?;
                                return Ok(());
                            }
                            ctx.events
                                .publish(WsEvent::ContainerStopped {
                                    seal_id,
                                    reason: stop_reason,
                                })
                                .await?;
                            return Ok(());
                        }
                        ProviderView::Missing => {
                            tracing::warn!(
                                ?seal_id,
                                error = %e,
                                "sandbox.stop errored and the sandbox is gone; recording Failed"
                            );
                            if let Some(sb) = sandbox_id.as_deref().filter(|s| !s.is_empty()) {
                                if !ctx
                                    .deployments
                                    .set_container_stage_if(
                                        seal_id,
                                        sb,
                                        expected_tag,
                                        None,
                                        StageStatus::Failed {
                                            at: Utc::now(),
                                            reason: "the sandbox is gone".to_string(),
                                        },
                                    )
                                    .await?
                                {
                                    stop_missed_the_row(ctx, seal_id, Some(sb)).await?;
                                    return Ok(());
                                }
                            }
                            ctx.events
                                .publish(WsEvent::ContainerFailed {
                                    seal_id,
                                    reason: "the sandbox is gone".to_string(),
                                })
                                .await?;
                            return Ok(());
                        }
                        ProviderView::Broken => {
                            tracing::warn!(
                                ?seal_id,
                                error = %e,
                                "sandbox.stop errored and the sandbox is broken; recording Failed"
                            );
                            let stage_reason = format!(
                                "sandbox {}",
                                reread_info
                                    .as_ref()
                                    .map(|i| i.state.as_str())
                                    .unwrap_or("error")
                            );
                            if let Some(sb) = sb.as_deref().filter(|s| !s.is_empty()) {
                                if !ctx
                                    .deployments
                                    .set_container_stage_if(
                                        seal_id,
                                        sb,
                                        expected_tag,
                                        None,
                                        StageStatus::Failed {
                                            at: Utc::now(),
                                            reason: stage_reason.clone(),
                                        },
                                    )
                                    .await?
                                {
                                    stop_missed_the_row(ctx, seal_id, Some(sb)).await?;
                                    return Ok(());
                                }
                            }
                            ctx.events
                                .publish(WsEvent::ContainerFailed {
                                    seal_id,
                                    reason: stage_reason,
                                })
                                .await?;
                            return Ok(());
                        }
                        ProviderView::Running
                        | ProviderView::StartPending
                        | ProviderView::StartStuck
                        | ProviderView::Unknown => {}
                    }
                }
                tracing::warn!(
                    ?seal_id,
                    error = %e,
                    "sandbox.stop refused and the provider does not report the sandbox down; the job fails with its reason"
                );
                let warning = format!(
                    "stop refused: {}",
                    attestor_shared::without_addresses(&reason)
                );
                ctx.deployments
                    .record_provision_error(seal_id, warning.clone(), false, None)
                    .await?;
                ctx.events
                    .publish(WsEvent::ContainerWarning {
                        seal_id,
                        reason: warning.clone(),
                    })
                    .await?;
                anyhow::bail!(warning);
            }
            let now = Utc::now();
            let reason = if principal.operator_version.is_some() {
                "operator_stop"
            } else {
                "user_stop"
            }
            .to_string();
            if !ctx
                .deployments
                .complete_runtime_stop(
                    seal_id,
                    sandbox_id.as_deref(),
                    generation,
                    StageStatus::Stopped {
                        at: now,
                        reason: reason.clone(),
                    },
                )
                .await?
            {
                stop_missed_the_row(ctx, seal_id, sandbox_id.as_deref()).await?;
                return Ok(());
            }
            ctx.events
                .publish(WsEvent::ContainerStopped { seal_id, reason })
                .await?;
            Ok(())
        }
        JobPayload::SandboxRecreate {
            seal_id,
            sandbox_envelope,
        } => handle_sandbox_recreate(ctx, seal_id, sandbox_envelope).await,
        JobPayload::ResumeDeploy {
            seal_id,
            artifacts,
            sandbox_envelope,
        } => handle_resume_deploy(ctx, seal_id, artifacts, sandbox_envelope).await,
        JobPayload::SandboxTeardown {
            seal_id,
            expected_sandbox_id,
        } => handle_sandbox_teardown(ctx, seal_id, expected_sandbox_id).await,
        JobPayload::Clone {
            new_seal_id,
            source_seal_id,
            target_owner,
            name,
            description,
            image,
            authorization,
            owner_signer,
        } => {
            handle_clone(
                ctx,
                new_seal_id,
                source_seal_id,
                target_owner,
                name,
                description,
                image,
                authorization.with_owner_signer(owner_signer),
            )
            .await
        }
    }
}

/// Layer 2 of seal-bound-transfer ownership: tear down the prior owner's
/// running container after the token was transferred. Enqueued by the
/// indexer's `on_transfer`. Uses the attestor's admin signer (no owner
/// envelope) to `admin_delete` the sandbox. Best-effort: a failure here just
/// means the container lingers until the sandbox runtime GCs it — the sealed
/// fail-safe self-kill (deferred #5) is the guarantee, this is cleanup.
async fn handle_sandbox_teardown(
    ctx: &Ctx,
    seal_id: SealId,
    expected_sandbox_id: Option<String>,
) -> anyhow::Result<()> {
    // Never resolve an old teardown job to a newer owner's container: only
    // the sandbox captured when the transfer was observed is torn down.
    let Some(sb) = expected_sandbox_id.filter(|s| !s.is_empty()) else {
        tracing::warn!(?seal_id, "teardown without a captured sandbox ignored");
        return Ok(());
    };
    tracing::info!(
        ?seal_id,
        sandbox_id = %sb,
        "ownership transfer: tearing down prior owner's sandbox"
    );
    match ctx.sandbox.admin_delete(&sb).await {
        Ok(()) => {
            ctx.deployments
                .complete_operator_teardown(seal_id, &sb)
                .await?
        }
        Err(e) => {
            tracing::warn!(
                ?seal_id,
                sandbox_id = %sb,
                error = %e,
                "teardown: admin_delete failed; queued for the reaper"
            );
            ctx.deployments
                .enqueue_operator_teardown(seal_id, &sb)
                .await?;
        }
    }
    // Reset the container track so the deployment shows Ready (provisioned on
    // chain + storage, no running container), NOT Stopped (implies resumable —
    // the sandbox is deleted) or Failed (implies a crash). A transfer leaves
    // the agent awaiting the NEW owner to bring it online via a fresh deploy.
    // This clears the now-stale sandbox_id / provisioned_at and drops it out
    // of the phase='running' health sweep so it can't be flipped to Failed.
    if let Err(e) = ctx
        .deployments
        .reset_container_track(seal_id, Some(&sb))
        .await
    {
        tracing::warn!(?seal_id, error = %e, "teardown: reset_container_track failed (non-fatal)");
    }
    if let Ok(Some(d)) = ctx.deployments.get(seal_id).await {
        let _ = ctx
            .events
            .publish(WsEvent::PhaseChanged {
                seal_id,
                phase: d.phase,
            })
            .await;
    }
    Ok(())
}

fn is_complete(d: &Deployment) -> bool {
    matches!(d.storage_stage, StageStatus::Confirmed { .. })
        && matches!(d.mint_stage, StageStatus::Confirmed { .. })
}

async fn load(ctx: &Ctx, seal_id: SealId) -> anyhow::Result<Deployment> {
    ctx.deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("the deployment vanished"))
}

async fn record_minted(ctx: &Ctx, seal_id: SealId, agent_id: AgentId) -> anyhow::Result<()> {
    ctx.deployments.set_agent_id(seal_id, agent_id).await?;
    ctx.events
        .publish(WsEvent::MintConfirmed { seal_id, agent_id })
        .await
}

async fn complete_identity(
    ctx: &Ctx,
    seal_id: SealId,
    carried: Vec<IDataArtifact>,
) -> anyhow::Result<Deployment> {
    match try_complete_identity(ctx, seal_id, carried).await {
        Ok(d) => Ok(d),
        Err(e) => {
            let e = say_why(ctx, seal_id, e).await;
            Err(settled_failure(ctx, seal_id, e).await)
        }
    }
}

async fn say_why(ctx: &Ctx, seal_id: SealId, e: anyhow::Error) -> anyhow::Error {
    let reason = attestor_shared::without_addresses(&format!("{e:#}"));
    let _ = ctx
        .events
        .publish(WsEvent::ContainerWarning { seal_id, reason })
        .await;
    e
}

async fn try_complete_identity(
    ctx: &Ctx,
    seal_id: SealId,
    carried: Vec<IDataArtifact>,
) -> anyhow::Result<Deployment> {
    let mut d = load(ctx, seal_id).await?;
    if is_complete(&d) {
        return Ok(d);
    }
    if let StageStatus::Submitted { tx_hash, at } = d.mint_stage {
        resolve_submitted_mint(ctx, seal_id, tx_hash, at).await?;
        d = load(ctx, seal_id).await?;
    }
    let is_minted = |d: &Deployment| matches!(d.mint_stage, StageStatus::Confirmed { .. });
    if !is_minted(&d) {
        if let Some(agent_id) = ctx.chain.get_agent_id_by_seal_id(seal_id).await? {
            tracing::info!(?seal_id, %agent_id, "resume: the mint is on chain already, recording it");
            record_minted(ctx, seal_id, agent_id).await?;
            d = load(ctx, seal_id).await?;
        }
    }
    if let (Some(recipe), false) = (d.clone_params.clone(), is_minted(&d)) {
        tracing::info!(?seal_id, "resume(clone): running the clone again from its recipe");
        handle_clone(
            ctx,
            seal_id,
            recipe.source_seal_id,
            d.owner,
            recipe.name,
            recipe.description,
            recipe.image,
            recipe.authorization.with_owner_signer(recipe.owner_signer),
        )
        .await?;
        return load(ctx, seal_id).await;
    }
    let artifacts = if d.i_data.is_empty() {
        carried
    } else {
        d.i_data.clone()
    };
    if !matches!(d.storage_stage, StageStatus::Confirmed { .. }) {
        if artifacts.iter().all(|a| a.ciphertext.is_empty()) {
            find_in_storage(ctx, seal_id, d.agent_id).await?;
        } else {
            tracing::info!(?seal_id, "resume: storing its data again");
            run_storage_track(ctx, seal_id, &artifacts).await?;
        }
    }
    if !is_minted(&d) {
        if artifacts.is_empty() {
            fail_mint(ctx, seal_id, NOTHING_TO_MINT.to_string()).await?;
            anyhow::bail!(NOTHING_TO_MINT);
        }
        tracing::info!(?seal_id, "resume: minting it again");
        let mint_params = MintParams {
            to: d.owner,
            agent_uri: String::new(),
            metadata: Vec::new(),
            intelligent_datas: artifacts
                .iter()
                .map(|a| IntelligentData {
                    description: a.description.clone(),
                    data_hash: a.data_hash,
                })
                .collect(),
            sealed_keys: artifacts.iter().map(|a| a.sealed_key.clone()).collect(),
            agent_seal: d.agent_seal_addr,
            seal_id,
        };
        run_mint_track(ctx, seal_id, mint_params).await?;
    }
    load(ctx, seal_id).await
}

async fn find_in_storage(
    ctx: &Ctx,
    seal_id: SealId,
    agent_id: Option<AgentId>,
) -> anyhow::Result<()> {
    let Some(agent_id) = agent_id else {
        return fail_storage(ctx, seal_id, NEVER_STORED.to_string()).await;
    };
    let entries = ctx.chain.intelligent_datas_of(agent_id).await?;
    if entries.is_empty() {
        return fail_storage(ctx, seal_id, NEVER_STORED.to_string()).await;
    }
    for entry in &entries {
        if !ctx.storage.holds(entry.data_hash).await? {
            tracing::warn!(?seal_id, root = ?entry.data_hash, "resume: an entry is not in storage");
            return fail_storage(ctx, seal_id, NOT_IN_STORAGE.to_string()).await;
        }
    }
    tracing::info!(?seal_id, "resume: its data is in storage");
    ctx.deployments
        .set_storage_stage(seal_id, StageStatus::Confirmed { at: Utc::now() })
        .await?;
    ctx.events
        .publish(WsEvent::StorageConfirmed { seal_id })
        .await
}

async fn resolve_submitted_mint(
    ctx: &Ctx,
    seal_id: SealId,
    tx_hash: Option<B256>,
    sent_at: DateTime<Utc>,
) -> anyhow::Result<()> {
    if let Some(agent_id) = ctx.chain.get_agent_id_by_seal_id(seal_id).await? {
        return record_minted(ctx, seal_id, agent_id).await;
    }
    let Some(tx_hash) = tx_hash else {
        anyhow::bail!("its mint is still being looked up on chain; try again in a few minutes");
    };
    let receipt = match ctx.chain.transaction_outcome(tx_hash).await? {
        TransactionOutcome::Mined(receipt) => receipt,
        TransactionOutcome::Unknown if sent_at < Utc::now() - MINT_UNRESOLVED_AFTER => {
            return close_mint(ctx, seal_id, Some(tx_hash), DROPPED_MINT.to_string()).await;
        }
        _ => tokio::time::timeout(RETRY_RECEIPT_WAIT, ctx.chain.wait_receipt(tx_hash))
            .await
            .map_err(anyhow::Error::from)
            .and_then(|read| read)
            .map_err(|e| {
                anyhow::anyhow!(
                    "its mint was sent, but the chain has not answered yet; try again in a few \
                     minutes ({tx_hash:?}: {e:#})"
                )
            })?,
    };
    match settle_mined_mint(ctx, seal_id, Some(tx_hash), receipt).await? {
        None => Ok(()),
        Some(reason) => anyhow::bail!(reason),
    }
}

async fn handle_resume_deploy(
    ctx: &Ctx,
    seal_id: SealId,
    artifacts: Vec<IDataArtifact>,
    sandbox_envelope: Option<SandboxEnvelope>,
) -> anyhow::Result<()> {
    let before = load(ctx, seal_id).await?;
    let finishes_clone = before.is_an_unfinished_clone();
    let d = complete_identity(ctx, seal_id, artifacts).await?;
    if finishes_clone {
        if let (Some(recipe), true) = (&d.clone_params, d.agent_uri.is_empty()) {
            run_phase2(
                ctx,
                seal_id,
                &recipe.name,
                &recipe.description,
                recipe.image.as_deref(),
            )
            .await?;
        }
        return Ok(());
    }

    // ── Container escalation → SandboxRecreate. Fires when there's no
    //    serving container AND no existing sandbox to drive phase 2 with:
    //      - Failed / Stopped       → the sandbox died or was paused and
    //                                 then lost; respawn a fresh one.
    //      - NotStarted, no sandbox → minted agent whose container never
    //                                 came up (deploy interrupted after
    //                                 mint), or a post-transfer reset
    //                                 (Layer-2 teardown clears
    //                                 container_stage to NotStarted and
    //                                 drops sandbox_id). Without this arm
    //                                 such a deployment is a dead end: the
    //                                 phase-2 block below requires
    //                                 sandbox_id.is_some(), so /retry would
    //                                 silently no-op.
    //    NotStarted *with* a sandbox_id is NOT escalated — that's the
    //    "phase 2 pending on an existing sandbox" case, handled by the
    //    phase-2 block below (recreating would needlessly kill a live box).
    //    SandboxRecreate handles every subcase internally:
    //      - agent_uri empty  → run_phase2 with the new sandbox_id
    //      - agent_uri set    → refresh_agent_card_url with new id
    //    create (vs start) is correct even when no sandbox exists:
    //    handle_sandbox_recreate treats a None old_sandbox_id as a fresh
    //    spawn and skips orphan cleanup.
    //    Without the envelope we can't (Daytona auth), so log + return.
    if d.needs_fresh_sandbox() {
        if let Some(env) = sandbox_envelope {
            tracing::info!(
                ?seal_id,
                "resume: container unhealthy, escalating to SandboxRecreate via attached envelope"
            );
            // LEGACY(framework-migration): the fresh container runs 0g-harness
            // (every create signs its image), which converts an agent recorded
            // on a retired framework at this boot. The row records it, as
            // /reset and /start do with the framework they carry.
            if d.framework
                .as_deref()
                .is_some_and(attestor_shared::retired_frameworks::is_retired)
            {
                ctx.deployments
                    .set_framework(
                        seal_id,
                        attestor_shared::retired_frameworks::SUCCESSOR.to_string(),
                    )
                    .await?;
            }
            return handle_sandbox_recreate(ctx, seal_id, env).await;
        }
        tracing::info!(
            ?seal_id,
            "resume: container unhealthy, no envelope — deferring to next /retry with signature"
        );
        return Ok(());
    }

    // ── Phase 2 retry ── (only reached when c is healthy)
    // Phase 2 is "complete" when agent_uri is non-empty (it's the OSS
    // URL written at the very end). If phase 1 all confirmed but
    // agent_uri still empty, run phase 2 — pulling name/description/
    // image from the stub agent_card written by handle_deploy.
    let phase1_done = matches!(d.storage_stage, StageStatus::Confirmed { .. })
        && matches!(d.mint_stage, StageStatus::Confirmed { .. })
        && d.sandbox_id.is_some();
    let phase2_pending = d.agent_uri.is_empty();
    if phase1_done && phase2_pending {
        tracing::info!(?seal_id, "resume: re-running phase 2");
        let (name, description, image) = read_stub_card(&d.agent_card)?;
        run_phase2(ctx, seal_id, &name, &description, image.as_deref()).await?;
    }
    Ok(())
}

/// Pull the (name, description, image) tuple out of the stub
/// AgentCard written at deploy time by `handle_deploy`. Resume's
/// phase-2 reconstruction needs these as inputs to `build_agent_card`.
///
/// Errors if any required field is missing — that means the deploy
/// flow was killed before the stub got persisted, in which case
/// recovery isn't meaningful (no agent_id either, etc.).
fn read_stub_card(card: &serde_json::Value) -> anyhow::Result<(String, String, Option<String>)> {
    let obj = card
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("stub agent_card not a JSON object"))?;
    let name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("stub agent_card missing `name`"))?
        .to_string();
    let description = obj
        .get("description")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("stub agent_card missing `description`"))?
        .to_string();
    let image = obj
        .get("image")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Ok((name, description, image))
}

/// Spin a fresh sandbox to recover an `inactive` agent whose previous
/// container never finished attestation (or has been GC'd by the
/// sandbox runtime). Phase 1 mint + storage are assumed done already
/// (caller checked is_provisioned-equivalent state); we only redo the
/// container side of the deploy plus a minimal AgentCard.url refresh.
async fn handle_sandbox_recreate(
    ctx: &Ctx,
    seal_id: SealId,
    envelope: SandboxEnvelope,
) -> anyhow::Result<()> {
    // Capture the old sandbox_id BEFORE we overwrite — needed for
    // best-effort orphan cleanup at the end of this handler.
    let permission = create_permission(&load(ctx, seal_id).await?);
    let principal = authorize_job(ctx, seal_id, &envelope, permission).await?;
    // §6: a reset looks before it stops. The old sandbox is looked at or
    // stopped and a new ticket minted only when the request can still buy
    // its call, lasts long enough, and a provider could host the agent.
    if let Err(error) = ctx.ways.look_before_reset(&envelope).await {
        if is_used_already(&error) {
            tracing::warn!(
                ?seal_id,
                error = %error,
                "sandbox recreate: the request arrived twice; the first copy tells"
            );
            anyhow::bail!(format!("the agent was not reset: {error}"));
        }
        tell_refused_by(
            ctx.deployments.as_ref(),
            ctx.events.as_ref(),
            seal_id,
            "reset",
            &row_words(&error),
        )
        .await?;
        anyhow::bail!(format!("the agent was not reset: {error}"));
    }
    let deployment = match try_complete_identity(ctx, seal_id, Vec::new()).await {
        Ok(deployment) => deployment,
        Err(e) => {
            tell_refused_by(
                ctx.deployments.as_ref(),
                ctx.events.as_ref(),
                seal_id,
                "reset",
                &format!("{e:#}"),
            )
            .await?;
            return Err(settled_failure(ctx, seal_id, e).await);
        }
    };
    let old_sandbox_id = deployment.sandbox_id.clone();
    // The boot as it stands before this reset mints its own ticket: §6 gives
    // it back when the create certainly made nothing.
    let old_boot = ctx.deployments.boot_authorization(seal_id).await?;
    if let Some(boot) = &old_boot {
        if boot.enabled
            && boot.sandbox_id.is_none()
            && ctx
                .runtime_creates
                .has_pending(seal_id, boot.generation)
                .await?
        {
            tell_refused_by(
                ctx.deployments.as_ref(),
                ctx.events.as_ref(),
                seal_id,
                "reset",
                "the sandbox of the last start is still being set up; try again in a few minutes",
            )
            .await?;
            return Ok(());
        }
    }

    if let Some(old) = old_sandbox_id.as_deref().filter(|s| !s.is_empty()) {
        let view = provider_view(ctx, seal_id, Some(old)).await;
        if matches!(
            view,
            ProviderView::Running
                | ProviderView::StartPending
                | ProviderView::StartStuck
                | ProviderView::Unknown
        ) {
            if let Err(error) = ctx.ways.check_create_again(&envelope).await {
                if is_used_already(&error) {
                    tracing::warn!(
                        ?seal_id,
                        error = %error,
                        "sandbox recreate: the request arrived twice; the first copy tells"
                    );
                    anyhow::bail!(format!("the agent was not reset: {error}"));
                }
                tell_refused_by(
                    ctx.deployments.as_ref(),
                    ctx.events.as_ref(),
                    seal_id,
                    "reset",
                    &row_words(&error),
                )
                .await?;
                anyhow::bail!(format!("the agent was not reset: {error}"));
            }
            if let Err(e) = ctx.sandbox.stop_as_app(seal_id, old).await {
                anyhow::bail!(refuse_recreate_without_stopping(ctx, seal_id, &e).await);
            }
        }
    }

    // Spawn the new sandbox. On failure we keep the old sandbox_id in
    // place — its container is presumably still wherever it was, and
    // we don't want to leave the deployment pointing at a sandbox that
    // never came up.
    let boot_ticket = attestor_shared::auth::status::new_boot_ticket();
    let generation = prepare_runtime_boot(
        ctx,
        seal_id,
        Some(attestor_shared::auth::status::binding_hash(&boot_ticket)),
        principal,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!(CHANGED_MEANWHILE))?;
    anyhow::ensure!(
        ctx.deployments
            .transition_runtime(
                seal_id,
                old_sandbox_id.as_deref(),
                Some(generation),
                StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now()
                },
                Some(Utc::now() + PROVISION_TIMEOUT),
                None,
            )
            .await?,
        CHANGED_MEANWHILE
    );
    ctx.events
        .publish(WsEvent::ContainerStarting { seal_id })
        .await?;
    // Fence the previous boot before granting this revision its fresh attempt.
    ctx.deployments
        .retry_settings(seal_id, deployment.settings_version)
        .await?;
    let resp = match ctx
        .sandbox
        .create(seal_id, &envelope, Some(&boot_ticket))
        .await
    {
        Ok(r) => r,
        Err(e) => {
            if nothing_was_created(&e) {
                let why = match e.downcast_ref::<SandboxError>() {
                    Some(unsent) if unsent.status.is_none() => unsent.message.clone(),
                    Some(_) => create_failure_reason(&e, "bring back online", "sandbox recreate").1,
                    None => row_words(&e),
                };
                if let Some(refused) = give_back_the_boot(
                    ctx,
                    seal_id,
                    generation,
                    old_boot.as_ref(),
                    old_sandbox_id.as_deref(),
                    principal.owner,
                    &why,
                )
                .await?
                {
                    tracing::warn!(
                        ?seal_id,
                        error = %e,
                        "sandbox recreate: no sandbox was made; the old sandbox keeps its boot"
                    );
                    ctx.events
                        .publish(WsEvent::ContainerStopped {
                            seal_id,
                            reason: refused.clone(),
                        })
                        .await?;
                    anyhow::bail!(refused);
                }
            }
            let now = Utc::now();
            // No sandbox was created either way; the agent stays recoverable
            // (Failed → Offline for a minted agent, offering "bring online").
            // Classify by status: a TRANSIENT condition (balance gap, lock,
            // rate limit, upstream hiccup) is owner-recoverable — warn + no
            // bail (so we don't hammer create in a retry loop). A FATAL error
            // surfaces as ContainerFailed + bails.
            let (transient, reason) =
                create_failure_reason(&e, "bring back online", "sandbox recreate");
            if !ctx
                .deployments
                .transition_runtime(
                    seal_id,
                    old_sandbox_id.as_deref(),
                    Some(generation),
                    StageStatus::Failed {
                        at: now,
                        reason: reason.clone(),
                    },
                    None,
                    None,
                )
                .await?
            {
                return Ok(());
            }
            if transient {
                tracing::warn!(?seal_id, error = %e, "sandbox recreate: transient condition; awaiting retry");
                ctx.events
                    .publish(WsEvent::ContainerWarning { seal_id, reason })
                    .await?;
                return Ok(());
            }
            ctx.events
                .publish(WsEvent::ContainerFailed {
                    seal_id,
                    reason: reason.clone(),
                })
                .await?;
            anyhow::bail!(reason);
        }
    };

    // New sandbox_id replaces the stale one. The new ticket already cleared
    // the old container record; the new container's first `/provision`
    // records its own certificate, which must be for the key the provider
    // certified in this response.
    warn_uncertified_create(seal_id, &resp);
    if let Err(e) = bind_created_runtime(
        ctx,
        seal_id,
        principal,
        &resp,
        generation,
        old_sandbox_id.as_deref(),
    )
    .await
    {
        if binding_is_unavailable(&e) {
            ctx.events
                .publish(WsEvent::ContainerWarning {
                    seal_id,
                    reason: create_recovery_warning(&e, &resp.id),
                })
                .await?;
            return Err(e.context("accepted create awaiting recovery"));
        }
        let _ = ctx
            .deployments
            .transition_runtime(
                seal_id,
                old_sandbox_id.as_deref(),
                Some(generation),
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "failed to persist new sandbox ID".into(),
                },
                None,
                None,
            )
            .await;
        match cleanup_unbound_runtime(ctx, seal_id, &resp.id).await {
            Ok(()) => complete_denied_create(ctx, seal_id, generation, &resp.id).await,
            Err(cleanup) => {
                tracing::error!(?seal_id, sandbox_id = %resp.id, error = %cleanup, "unbound sandbox cleanup remains pending")
            }
        }
        return Err(e.context("persist new sandbox ID"));
    }
    if let Some(old) = old_sandbox_id.filter(|o| !o.is_empty() && *o != resp.id) {
        if let Err(e) = ctx
            .deployments
            .enqueue_operator_teardown(seal_id, &old)
            .await
        {
            tracing::error!(?seal_id, old_sandbox_id = %old, error = %e, "the replaced sandbox could not be queued for deletion");
        }
        if let Err(e) = ctx.deployments.teardown_was_told_to_stop(seal_id, &old).await {
            tracing::error!(?seal_id, old_sandbox_id = %old, error = %e, "the replaced sandbox is deleted without waiting for its last save");
        }
        if is_still_stopping(ctx, seal_id, &old).await.unwrap_or(false) {
            tokio::spawn(delete_once_stopped(ctx.clone(), seal_id, old));
        } else {
            reap_teardowns_of(ctx, seal_id).await;
        }
    }

    // Two paths depending on whether phase 2 already ran for this
    // deployment:
    //   - agent_uri set → phase 2 ran with the OLD sandbox_id; we just
    //     overwrite the OSS card to point its `url` at the new
    //     sandbox_id. tokenURI on chain unchanged (same OSS key).
    //   - agent_uri empty → phase 2 NEVER ran (initial deploy was
    //     interrupted, or the c-health guard in resume deferred it).
    //     Run the full phase-2 flow with the new sandbox_id so the
    //     AgentCard lands on chain for the first time.
    let post_recreate = ctx
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("deployment vanished mid-recreate"))?;
    if post_recreate.agent_uri.is_empty() {
        // Reconstruct phase 2 inputs from the stub agent_card.
        match read_stub_card(&post_recreate.agent_card) {
            Ok((name, description, image)) => {
                if let Err(e) =
                    run_phase2(ctx, seal_id, &name, &description, image.as_deref()).await
                {
                    // Non-fatal: agent itself can still come up; user
                    // can `/retry` to drive phase 2 once root cause is
                    // resolved (which won't be c-health since we just
                    // spawned fresh).
                    tracing::warn!(?seal_id, error = %e, "phase 2 during recreate failed");
                }
            }
            Err(e) => {
                tracing::warn!(
                    ?seal_id,
                    error = %e,
                    "phase 2 inputs unavailable during recreate (no stub agent_card)"
                );
            }
        }
    } else {
        // Agent already on chain — only the AgentCard's `url` needs to
        // point at the new sandbox_id. Same OSS key overwrite, no
        // setAgentURI tx.
        if let Err(e) = refresh_agent_card_url(ctx, seal_id, &resp.id).await {
            // Non-fatal: the agent itself is alive once /provision
            // completes; a stale URL only hurts external readers.
            tracing::warn!(?seal_id, error = %e, "agent_card url refresh skipped");
        }
    }

    acknowledge_created_runtime(ctx, seal_id, generation, &resp.id).await;
    Ok(())
}

async fn refresh_agent_card_url(
    ctx: &Ctx,
    seal_id: SealId,
    new_sandbox_id: &str,
) -> anyhow::Result<()> {
    let d = ctx
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("deployment vanished mid-recreate"))?;
    anyhow::ensure!(
        d.sandbox_id.as_deref() == Some(new_sandbox_id),
        "runtime changed before card refresh"
    );
    if d.agent_card.is_null() || d.agent_card.as_object().map_or(true, |o| o.is_empty()) {
        // Phase 2 never ran — nothing cached to mutate. Bail; the user
        // can subsequently /retry to build the AgentCard from scratch.
        anyhow::bail!("no cached agent_card to refresh");
    }
    let mut card = d.agent_card.clone();
    let urls = preview_urls(ctx, new_sandbox_id).await?;
    let new_url = attestor_shared::agent_card::public_url(
        &ctx.cfg.sandbox_proxy_addr,
        urls.as_ref(),
        new_sandbox_id,
        ctx.cfg.agent_serve_port,
        &ctx.cfg.agent_serve_path,
    );
    if let Some(obj) = card.as_object_mut() {
        obj.insert("url".into(), serde_json::Value::String(new_url));
    }

    let oss_key = format!(
        "{}/{}/card.json",
        ctx.cfg.oss_key_prefix.trim_end_matches('/'),
        hex::encode(seal_id.as_slice())
    );
    let card_bytes = serde_json::to_vec(&card)?;
    let uri = ctx.oss.put_json(&oss_key, card_bytes).await?;
    ctx.deployments
        .set_agent_uri_and_card(seal_id, uri.clone(), card)
        .await?;
    if let Some(agent_id) = d.agent_id {
        ctx.events
            .publish(WsEvent::AgentURIUpdated {
                seal_id,
                agent_id,
                agent_uri: uri,
            })
            .await?;
    }
    Ok(())
}

/// The preview addresses of a placed sandbox, for `public_url`.
async fn preview_urls(
    ctx: &Ctx,
    sandbox_id: &str,
) -> anyhow::Result<Option<std::collections::BTreeMap<u16, String>>> {
    if sandbox_id.is_empty() {
        return Ok(None);
    }
    Ok(ctx
        .placements
        .get(sandbox_id)
        .await?
        .map(|placement| placement.preview_urls))
}

/// The deploy's mint track, as its container's wait sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MintTrack {
    Running,
    Done,
    Failed,
}

/// Why a deploy's container stopped waiting for the owner's credential set.
#[derive(Debug, PartialEq, Eq)]
enum CredentialWait {
    /// A set for the current ownership is stored.
    Stored,
    /// The mint failed: there is no agent to create a container for.
    MintFailed,
    /// `grace` passed after the mint without a set.
    AfterMint,
    /// `cap` passed without a set.
    Cap,
}

/// Wait until the agent has a credential set for its current ownership, the
/// mint fails, `grace` passes after the mint is done, or `cap` passes. A
/// container created after a set gets it at its first boot. Without one it
/// boots as before: the request half of the key (LEGACY(model-key)) still
/// reaches it.
async fn wait_for_credentials(
    ctx: &Ctx,
    seal_id: SealId,
    mut mint: tokio::sync::watch::Receiver<MintTrack>,
    grace: std::time::Duration,
    cap: std::time::Duration,
) -> CredentialWait {
    let cap_at = tokio::time::Instant::now() + cap;
    let mut grace_at: Option<tokio::time::Instant> = None;
    tracing::info!(?seal_id, "container waits for the owner's credential set");
    loop {
        if credential_set_stored(ctx, seal_id).await {
            tracing::info!(?seal_id, "credential set stored; creating the container");
            return CredentialWait::Stored;
        }
        let track = *mint.borrow_and_update();
        if track == MintTrack::Failed {
            tracing::info!(?seal_id, "the mint failed; no container is created");
            return CredentialWait::MintFailed;
        }
        let now = tokio::time::Instant::now();
        if track == MintTrack::Done && grace_at.is_none() {
            grace_at = Some(now + grace);
        }
        if grace_at.is_some_and(|at| now >= at && at <= cap_at) {
            tracing::warn!(
                ?seal_id,
                "no credential set {grace:?} after the mint; creating the container without it"
            );
            return CredentialWait::AfterMint;
        }
        if now >= cap_at {
            tracing::warn!(
                ?seal_id,
                "no credential set within {cap:?}; creating the container without it"
            );
            return CredentialWait::Cap;
        }
        let until = grace_at.map_or(cap_at, |at| at.min(cap_at));
        let tick = (until - now).min(std::time::Duration::from_secs(1));
        if grace_at.is_none() {
            // The mint's end wakes the wait at once. A track gone without a
            // result answers at once too, so it is slept on like the rest.
            tokio::select! {
                _ = tokio::time::sleep(tick) => {}
                changed = mint.changed() => {
                    if changed.is_err() {
                        tokio::time::sleep(tick).await;
                    }
                }
            }
        } else {
            tokio::time::sleep(tick).await;
        }
    }
}

/// A set the attestor would serve this agent's next boot (`credentials_for_boot`).
async fn credential_set_stored(ctx: &Ctx, seal_id: SealId) -> bool {
    let Ok(epoch) = ctx.credentials.epoch(seal_id).await else {
        return false;
    };
    matches!(ctx.credentials.get(seal_id).await, Ok(Some(c)) if c.owner_epoch == epoch)
}

async fn prepare_deploy(
    ctx: &Ctx,
    seal_id: SealId,
    inputs: &[IDataInput],
    name: &str,
    description: &str,
    image: Option<&str>,
) -> anyhow::Result<(Address, Vec<IDataArtifact>)> {
    load(ctx, seal_id).await?;
    let seal = ctx.crypto.derive_agent_seal(seal_id).await?;
    let mut artifacts = Vec::with_capacity(inputs.len());
    for input in inputs {
        let plaintext = serde_json::to_vec(&input.plaintext)?;
        let data_key = ctx.crypto.random_key_32();
        let ciphertext = ctx.crypto.aes_gcm_encrypt(&plaintext, &data_key)?;
        let root = ctx.storage.compute_root(&ciphertext).await?;
        let sealed = if ctx.cfg.pq_data_keys_enabled {
            data_key::seal(ctx.crypto.as_ref(), seal_id, &seal, &data_key).await?
        } else {
            // LEGACY(ecies-data-key)
            Bytes::from(ctx.crypto.ecies_encrypt(&data_key, &seal.pub_key)?)
        };
        let size = ciphertext.len();
        let on_chain_description = serde_json::json!({
            "role":        input.role,
            "extra":       input.extra,
            "storage_ptr": {
                "root_hash": format!("0x{}", hex::encode(root.as_slice())),
                "indexer":   ctx.cfg.storage_indexer,
                "size":      size,
            },
            "encryption":  "AES-GCM-256",
        })
        .to_string();
        artifacts.push(IDataArtifact {
            role: input.role.clone(),
            description: on_chain_description,
            storage_root: StorageRoot {
                root_hash: root,
                indexer: ctx.cfg.storage_indexer.clone(),
                size: size as u64,
            },
            sealed_key: sealed,
            data_hash: root,
            ciphertext: Bytes::from(ciphertext),
        });
    }
    ctx.deployments
        .set_i_data_artifacts(seal_id, artifacts.clone(), String::new())
        .await?;
    let stub_card = serde_json::json!({
        "name":        name,
        "description": description,
        "image":       image,
    });
    ctx.deployments
        .set_agent_uri_and_card(seal_id, String::new(), stub_card)
        .await?;
    Ok((seal.address, artifacts))
}

async fn handle_deploy(
    ctx: &Ctx,
    seal_id: SealId,
    owner: Address,
    i_data_inputs: Vec<IDataInput>,
    name: String,
    description: String,
    image: Option<String>,
    sandbox_envelope: Option<SandboxEnvelope>,
    await_credentials: bool,
) -> anyhow::Result<()> {
    let (agent_seal, artifacts) = {
        let mut pauses = [300u64, 2_000].into_iter();
        loop {
            let prepared = prepare_deploy(
                ctx,
                seal_id,
                &i_data_inputs,
                &name,
                &description,
                image.as_deref(),
            )
            .await;
            match (prepared, pauses.next()) {
                (Ok(prepared), _) => break prepared,
                (Err(e), Some(ms)) => {
                    tracing::warn!(?seal_id, error = %e, "deploy: preparing its data failed; trying again");
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                }
                (Err(e), None) => return Err(e.context("preparing its data")),
            }
        }
    };

    // Build mint params up-front (dataHashes are from local compute).
    let mint_params = MintParams {
        to: owner,
        agent_uri: String::new(),
        metadata: Vec::new(), // v0: skip metadata
        intelligent_datas: artifacts
            .iter()
            .map(|a| IntelligentData {
                description: a.description.clone(),
                data_hash: a.data_hash,
            })
            .collect(),
        sealed_keys: artifacts.iter().map(|a| a.sealed_key.clone()).collect(),
        agent_seal,
        seal_id,
    };

    // Fire storage + mint concurrently. The container track runs ONLY when a
    // sandbox envelope was provided; mint-only (envelope=None) skips provision
    // entirely — the agent lands Offline (container_stage stays NotStarted),
    // brought online later via /start.
    let storage_fut = run_storage_track(ctx, seal_id, &artifacts);
    // The container's wait for the credential set ends with the mint.
    let (mint_track, mint_seen) = tokio::sync::watch::channel(MintTrack::Running);
    let mint_fut = async {
        let res = run_mint_track(ctx, seal_id, mint_params).await;
        mint_track.send_replace(if res.is_ok() {
            MintTrack::Done
        } else {
            MintTrack::Failed
        });
        res
    };

    let (storage_res, mint_res, container_res) = if let Some(env) = &sandbox_envelope {
        let container_fut = async {
            if await_credentials {
                let waited = wait_for_credentials(
                    ctx,
                    seal_id,
                    mint_seen.clone(),
                    AFTER_MINT_GRACE,
                    AWAIT_CREDENTIALS,
                )
                .await;
                if waited == CredentialWait::MintFailed {
                    anyhow::bail!("no container: the mint failed");
                }
            }
            run_container_track(ctx, seal_id, env).await
        };
        let (s, m, c) = tokio::join!(storage_fut, mint_fut, container_fut);
        (s, m, Some(c))
    } else {
        let (s, m) = tokio::join!(storage_fut, mint_fut);
        (s, m, None::<anyhow::Result<()>>)
    };

    // Identity vs runtime: only storage/mint constitute the on-chain
    // IDENTITY. A container-track failure must NOT fail the deploy — the
    // agent is still minted, and `run_phase2` finalizes its card/URI with
    // an empty `url` (the runtime fills it in later via Bring online). The
    // agent lands Offline (minted, no running container), recoverable.
    if storage_res.is_err() || mint_res.is_err() {
        reap_teardowns_of(ctx, seal_id).await;
        storage_res?;
        mint_res?;
    }

    // Identity succeeded. A container-only failure is intentionally NOT
    // propagated — run_container_track already recorded its Failed stage
    // (with reason), and the agent stays Offline. Finalize identity either
    // way: with the sandbox_id when the container came up (real url), or
    // with an empty url when it didn't (filled later by Bring online).
    let _ = container_res;

    // Identity finalize: AgentCard → OSS → setAgentURI → ciphertext cleanup.
    run_phase2(ctx, seal_id, &name, &description, image.as_deref()).await?;

    Ok(())
}

/// Clone: mint a brand-new agent (`new_seal_id`) for `target_owner`, reusing
/// the source agent's iData. Each source `data_key` is re-sealed from the
/// source agentSeal to the clone's new agentSeal (deterministic KMS
/// derivation lets us re-derive the source priv to unseal, then seal to the
/// new pub); `storage_root`/`data_hash`/`description` are reused verbatim — the
/// source ciphertext on 0g-storage is shared, nothing is re-uploaded. Then
/// mint and finalize identity via `run_phase2`; the clone lands Offline for
/// `target_owner` to bring online later.
///
/// Mint path is selected by `authorization` (issue #133):
/// - `Owner` — `run_mint_track` (`registerWithSeal`), as before.
/// - `Contract` — `run_clone_from_track` (AgenticID `cloneFrom`): the owner's
///   on-chain `ICloneAuthorizer` is consulted ATOMICALLY inside the mint tx,
///   and the submitted dataHashes must match the source's live iData. A
///   policy deny / authorizer cleared by a transfer / stale re-seal reverts
///   the whole tx — the clone is simply not minted (fail-closed by
///   construction; the route's pre-check was UX only).
///
/// A pre-mint re-seal failure flips `mint_stage = Failed` (phase → Failed, so
/// the dead clone is visible, not stuck Deploying) and bails. Clone failures
/// aren't retryable via `/retry` in v0 — re-POST `/clone` with a new key.
#[allow(clippy::too_many_arguments)]
async fn handle_clone(
    ctx: &Ctx,
    new_seal_id: SealId,
    source_seal_id: SealId,
    target_owner: Address,
    name: String,
    description: String,
    image: Option<String>,
    authorization: JobCloneAuth,
) -> anyhow::Result<()> {
    let source = ctx
        .deployments
        .get(source_seal_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("clone: source deployment vanished"))?;
    let source_agent_id = source
        .agent_id
        .ok_or_else(|| anyhow::anyhow!("clone: source is not minted"))?;

    let new_kp = ctx.crypto.derive_agent_seal(new_seal_id).await?;
    let (idatas, sealed_keys) =
        read_and_reseal(ctx, new_seal_id, source_agent_id, source_seal_id, &new_kp).await?;

    // Stub card (UI/recovery fallback); run_phase2 overwrites it with the full
    // AgentCard. The clone's iData is authoritative on chain — we deliberately
    // do NOT persist an i_data snapshot in the clone's deployment row.
    let stub_card = serde_json::json!({
        "name": name,
        "description": description,
        "image": image,
    });
    ctx.deployments
        .set_agent_uri_and_card(new_seal_id, String::new(), stub_card)
        .await?;

    // Storage reuses the source's on-chain roots — nothing to upload, so mark
    // Confirmed directly (no run_storage_track).
    let now = Utc::now();
    ctx.deployments
        .set_storage_stage(new_seal_id, StageStatus::Confirmed { at: now })
        .await?;
    ctx.events
        .publish(WsEvent::StorageConfirmed {
            seal_id: new_seal_id,
        })
        .await?;

    // Mint the clone to the target owner. Owner mode: the source's CURRENT
    // on-chain iData (descriptions + dataHashes) with keys re-sealed to the
    // clone's agentSeal, via registerWithSeal. Contract mode: the same
    // artifacts via the policy-gated cloneFrom — the on-chain authorizer
    // consult is atomic with the mint, and the dataHashes we submit (read
    // live above, re-sealed just now) must match on-chain storage at mint
    // time or the tx reverts (stale re-seal → clean failure).
    // Owner mode mints through CloneGate when the gate has the owner path
    // (1.2.0+: the source's current owner needs no policy, and the clone
    // gets lineage); otherwise — no gate, an older gate, or a legacy job
    // without the signer — through registerWithSeal, and the lineage
    // backfill records the source later.
    match authorization {
        JobCloneAuth::Owner | JobCloneAuth::OwnerSigned { .. } => {
            let signer = match authorization {
                JobCloneAuth::OwnerSigned { signer } if owner_clone_through_gate(ctx).await => {
                    Some(signer)
                }
                _ => None,
            };
            match signer {
                Some(caller) => {
                    let agent_seal = new_kp.address;
                    mint_clone_from(
                        ctx,
                        new_seal_id,
                        source_agent_id,
                        source_seal_id,
                        &new_kp,
                        (idatas, sealed_keys),
                        |data_hashes, sealed_keys| CloneFromParams {
                            source_agent_id,
                            to: target_owner,
                            data_hashes,
                            sealed_keys,
                            agent_seal,
                            seal_id: new_seal_id,
                            caller,
                            authorizer: Address::ZERO,
                            auth_data: Bytes::new(),
                        },
                    )
                    .await?;
                }
                None => {
                    let mint_params = MintParams {
                        to: target_owner,
                        agent_uri: String::new(),
                        metadata: Vec::new(),
                        intelligent_datas: idatas,
                        sealed_keys,
                        agent_seal: new_kp.address,
                        seal_id: new_seal_id,
                    };
                    run_mint_track(ctx, new_seal_id, mint_params).await?;
                }
            }
        }
        JobCloneAuth::Contract {
            authorizer,
            auth_data,
            caller,
        } => {
            let agent_seal = new_kp.address;
            mint_clone_from(
                ctx,
                new_seal_id,
                source_agent_id,
                source_seal_id,
                &new_kp,
                (idatas, sealed_keys),
                |data_hashes, sealed_keys| CloneFromParams {
                    source_agent_id,
                    to: target_owner,
                    data_hashes,
                    sealed_keys,
                    agent_seal,
                    seal_id: new_seal_id,
                    caller,
                    authorizer,
                    auth_data: auth_data.clone(),
                },
            )
            .await?;
        }
    }

    // Identity finalize (card + setAgentURI, empty url). Container never
    // runs → clone lands Offline; target owner brings it online later.
    run_phase2(ctx, new_seal_id, &name, &description, image.as_deref()).await?;

    Ok(())
}

/// The source's current iData and sealed keys read from chain, with every
/// data key re-sealed to the clone's agentSeal. A re-seal failure marks the
/// clone's mint failed.
async fn read_and_reseal(
    ctx: &Ctx,
    new_seal_id: SealId,
    source_agent_id: AgentId,
    source_seal_id: SealId,
    new_kp: &AgentSealKeyPair,
) -> anyhow::Result<(Vec<IntelligentData>, Vec<Bytes>)> {
    // Read the AUTHORITATIVE current iData + sealed keys from CHAIN — not the
    // attestor DB snapshot, which is frozen at deploy time and goes stale once
    // the agent evolves its iData on chain (0g-agentic-id#27). The clone must
    // copy what the source agent actually runs now.
    let idatas = ctx.chain.intelligent_datas_of(source_agent_id).await?;
    let sealed = ctx.chain.sealed_keys_of(source_agent_id).await?;
    if idatas.is_empty() {
        anyhow::bail!("clone: source has no on-chain iData");
    }
    if idatas.len() != sealed.len() {
        anyhow::bail!(
            "clone: on-chain iData/sealedKeys length mismatch ({} vs {})",
            idatas.len(),
            sealed.len()
        );
    }

    ctx.deployments.note_source_version(new_seal_id, version_of(&idatas)).await?;

    // Re-seal every dataKey from the source agentSeal to the clone's new
    // agentSeal (KMS re-derives the source priv to unseal). Storage roots and
    // dataHashes in `idatas` are reused verbatim — same ciphertext on chain,
    // nothing re-uploaded. Pre-mint: on failure mark mint Failed + bail.
    // The source-seal KMS derive is async, so it's folded into the same
    // Result as the re-seal — any failure lands in the match below.
    let resealed: anyhow::Result<Vec<Bytes>> =
        match ctx.crypto.derive_agent_seal(source_seal_id).await {
            Ok(source_kp) => {
                data_key::reseal(
                    ctx.crypto.as_ref(),
                    (source_seal_id, &source_kp),
                    (new_seal_id, new_kp),
                    &sealed,
                )
                .await
            }
            Err(e) => Err(e),
        };
    let sealed_keys = match resealed {
        Ok(v) => v,
        Err(e) => {
            let now = Utc::now();
            let reason = format!("clone re-seal: {e}");
            tracing::warn!(?new_seal_id, ?source_seal_id, error = %e, "clone: re-seal failed");
            let _ = ctx
                .deployments
                .set_mint_stage(
                    new_seal_id,
                    StageStatus::Failed {
                        at: now,
                        reason: reason.clone(),
                    },
                )
                .await;
            anyhow::bail!(reason);
        }
    };
    Ok((idatas, sealed_keys))
}

/// How many cloneFrom mints a clone makes when the source committed under
/// the mint (between the last read and the transaction): CloneGate reverts
/// a mint whose dataHashes are not the source's live ones.
const CLONE_FROM_ATTEMPTS: usize = 3;

/// What one cloneFrom mint came to.
enum CloneFromOutcome {
    Minted,
    /// The mint failed and the source's live dataHashes are no longer the
    /// ones it carried: read, re-seal and mint again.
    SourceMoved,
}

/// Mints a clone through cloneFrom from `prepared` (the source's iData and
/// its keys re-sealed to the clone), reading and re-sealing again when the
/// source moved before the mint (fresh_for_clone_from) or under it (at most
/// CLONE_FROM_ATTEMPTS mints). `params` builds each mint from the dataHashes
/// and the re-sealed keys.
async fn mint_clone_from(
    ctx: &Ctx,
    new_seal_id: SealId,
    source_agent_id: AgentId,
    source_seal_id: SealId,
    new_kp: &AgentSealKeyPair,
    mut prepared: (Vec<IntelligentData>, Vec<Bytes>),
    params: impl Fn(Vec<B256>, Vec<Bytes>) -> CloneFromParams,
) -> anyhow::Result<()> {
    for attempt in 1..=CLONE_FROM_ATTEMPTS {
        prepared = fresh_for_clone_from(
            ctx,
            new_seal_id,
            source_agent_id,
            source_seal_id,
            new_kp,
            prepared,
        )
        .await?;
        let data_hashes = prepared.0.iter().map(|d| d.data_hash).collect();
        let retry = attempt < CLONE_FROM_ATTEMPTS;
        match run_clone_from_track(
            ctx,
            new_seal_id,
            params(data_hashes, prepared.1.clone()),
            retry,
        )
        .await?
        {
            CloneFromOutcome::Minted => return Ok(()),
            CloneFromOutcome::SourceMoved => tracing::info!(
                ?new_seal_id,
                attempt,
                "clone: the source committed under the mint; reading it again"
            ),
        }
    }
    anyhow::bail!("clone: the source kept committing under the mint")
}

/// Whether the source's live dataHashes are no longer `submitted` (false
/// when they cannot be read: the failure then stands).
async fn source_moved(ctx: &Ctx, source_agent_id: AgentId, submitted: &[B256]) -> bool {
    match ctx.chain.intelligent_datas_of(source_agent_id).await {
        Ok(live) => {
            live.len() != submitted.len()
                || live.iter().zip(submitted).any(|(a, b)| a.data_hash != *b)
        }
        Err(_) => false,
    }
}

/// Before a cloneFrom mint: when the source committed since `prepared` was
/// read, read and re-seal it again, so the mint carries the source's live
/// dataHashes (CloneGate reverts a mint whose dataHashes are not the
/// source's live ones). A commit after this check is mint_clone_from's to
/// handle: it mints again.
async fn fresh_for_clone_from(
    ctx: &Ctx,
    new_seal_id: SealId,
    source_agent_id: AgentId,
    source_seal_id: SealId,
    new_kp: &AgentSealKeyPair,
    prepared: (Vec<IntelligentData>, Vec<Bytes>),
) -> anyhow::Result<(Vec<IntelligentData>, Vec<Bytes>)> {
    let submitted: Vec<B256> = prepared.0.iter().map(|d| d.data_hash).collect();
    if !source_moved(ctx, source_agent_id, &submitted).await {
        return Ok(prepared);
    }
    tracing::info!(
        ?new_seal_id,
        "clone: the source committed since it was read; reading it again"
    );
    read_and_reseal(ctx, new_seal_id, source_agent_id, source_seal_id, new_kp).await
}

/// Whether owner-mode clones mint through CloneGate `cloneFrom`: a gate is
/// configured and its `VERSION()` has the owner path (1.2.0+). When the read
/// fails the clone still mints, through `registerWithSeal` — the owner's
/// signature was verified at the route either way, and the lineage backfill
/// records the source later.
async fn owner_clone_through_gate(ctx: &Ctx) -> bool {
    match ctx.chain.clone_gate_version().await {
        Ok(Some(v)) => attestor_shared::chain::clone_gate_has_owner_path(&v),
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(error = %e, "clone: CloneGate VERSION() unreadable; owner clone mints through registerWithSeal");
            false
        }
    }
}

/// Clone mint through CloneGate `cloneFrom` (owner mode on a 1.2.0+ gate, and
/// contract mode): submit it and drive the mint
/// stage machine, mirroring `run_mint_track`'s transitions. The tx reverts
/// (policy deny / authorizer cleared / dataHash mismatch) surface as
/// `mint_stage = Failed` with the decoded revert reason — the clone is not
/// minted, fail-closed by construction. With `retry_if_moved`, a failure
/// while the source's live dataHashes are no longer the submitted ones is
/// `SourceMoved` instead (mint_clone_from reads and mints again).
async fn run_clone_from_track(
    ctx: &Ctx,
    seal_id: SealId,
    params: CloneFromParams,
    retry_if_moved: bool,
) -> anyhow::Result<CloneFromOutcome> {
    let (source_agent_id, submitted) = (params.source_agent_id, params.data_hashes.clone());
    // NB: explicit trait call — a bare `ctx.chain.clone_from(...)` would
    // resolve to `Clone::clone_from` on the Arc wrapper, not the chain method.
    let submit = match ChainClient::clone_from(ctx.chain.as_ref(), params).await {
        Ok(tx) => tx,
        Err(e) => {
            // The transaction may have gone out and minted after all.
            if let Some(agent_id) = minted_already(ctx, seal_id).await {
                record_minted(ctx, seal_id, agent_id).await?;
                return Ok(CloneFromOutcome::Minted);
            }
            if retry_if_moved && source_moved(ctx, source_agent_id, &submitted).await {
                return Ok(CloneFromOutcome::SourceMoved);
            }
            let now = Utc::now();
            let reason = format!("cloneFrom submit: {e}");
            ctx.deployments
                .set_mint_stage(
                    seal_id,
                    StageStatus::Failed {
                        at: now,
                        reason: reason.clone(),
                    },
                )
                .await?;
            ctx.events
                .publish(WsEvent::MintFailed {
                    seal_id,
                    reason: reason.clone(),
                })
                .await?;
            anyhow::bail!(reason);
        }
    };

    let now = Utc::now();
    ctx.deployments
        .set_mint_stage(
            seal_id,
            StageStatus::Submitted {
                at: now,
                tx_hash: Some(submit),
            },
        )
        .await?;
    ctx.events
        .publish(WsEvent::MintSubmitted {
            seal_id,
            tx_hash: submit,
        })
        .await?;

    let receipt = ctx.chain.wait_receipt(submit).await?;
    if !receipt.success {
        // An earlier attempt may have minted it (this one then reverts).
        if let Some(agent_id) = minted_already(ctx, seal_id).await {
            record_minted(ctx, seal_id, agent_id).await?;
            return Ok(CloneFromOutcome::Minted);
        }
    }
    if !receipt.success && retry_if_moved && source_moved(ctx, source_agent_id, &submitted).await {
        // The reverted transaction is not the clone's mint: a resume re-runs
        // the clone (handle_resume_deploy) instead of waiting on its receipt.
        ctx.deployments
            .set_mint_stage(seal_id, StageStatus::NotStarted)
            .await?;
        return Ok(CloneFromOutcome::SourceMoved);
    }
    if !receipt.success {
        let now = Utc::now();
        let reason = "cloneFrom reverted on chain".to_string();
        ctx.deployments
            .set_mint_stage(
                seal_id,
                StageStatus::Failed {
                    at: now,
                    reason: reason.clone(),
                },
            )
            .await?;
        ctx.events
            .publish(WsEvent::MintFailed {
                seal_id,
                reason: reason.clone(),
            })
            .await?;
        anyhow::bail!(reason);
    }
    let agent_id = receipt
        .agent_id
        .ok_or_else(|| anyhow::anyhow!("cloneFrom receipt missing ClonedFrom event"))?;
    record_minted(ctx, seal_id, agent_id).await?;
    Ok(CloneFromOutcome::Minted)
}

/// The agent id the seal is minted as on chain, if it is (None when it is
/// not, or that cannot be read).
async fn minted_already(ctx: &Ctx, seal_id: SealId) -> Option<AgentId> {
    ctx.chain
        .get_agent_id_by_seal_id(seal_id)
        .await
        .ok()
        .flatten()
}

/// Phase 2: build the canonical AgentCard, upload to OSS, write
/// `setAgentURI` on chain, persist the URL + JSON locally, and finally
/// clear the now-redundant ciphertext cached on each artifact.
///
/// Used both at initial deploy time (called from `handle_deploy` after
/// the three phase-1 tracks succeed) and during recovery
/// (`handle_resume_deploy` / `handle_sandbox_recreate`).
async fn run_phase2(
    ctx: &Ctx,
    seal_id: SealId,
    name: &str,
    description: &str,
    image: Option<&str>,
) -> anyhow::Result<()> {
    let d = ctx
        .deployments
        .get(seal_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("phase 2: deployment vanished"))?;
    let agent_id: AgentId = d
        .agent_id
        .ok_or_else(|| anyhow::anyhow!("phase 2: agent_id not recorded"))?;
    anyhow::ensure!(is_complete(&d), "phase 2: its data is not stored yet");
    // Identity finalize is independent of the runtime: the card's only
    // sandbox-dependent field is `url`, and that's empty (filled later by
    // refresh_agent_card_url, OSS-only) when no container exists yet. So we
    // do NOT require a sandbox_id here — a container failure must not block
    // minting the on-chain identity.
    let sandbox_id = d.sandbox_id.clone().unwrap_or_default();
    let agent_seal_addr = d.agent_seal_addr;
    let urls = preview_urls(ctx, &sandbox_id).await?;

    let agent_card = build_agent_card(AgentCardInputs {
        name,
        description,
        image,
        agent_id,
        agent_seal_addr,
        chain_id: ctx.cfg.chain_id,
        seal_id: &seal_id.0,
        sandbox_id: &sandbox_id,
        sandbox_proxy_addr: &ctx.cfg.sandbox_proxy_addr,
        agent_serve_port: ctx.cfg.agent_serve_port,
        agent_serve_path: &ctx.cfg.agent_serve_path,
        preview_urls: urls,
    });

    // Key under `{oss_key_prefix}/<sealId-hex>/card.json` so a shared
    // bucket across deployments namespaces cleanly by contract.
    let oss_key = format!(
        "{}/{}/card.json",
        ctx.cfg.oss_key_prefix.trim_end_matches('/'),
        hex::encode(seal_id.as_slice())
    );
    let card_bytes = serde_json::to_vec(&agent_card)?;
    let uri = ctx.oss.put_json(&oss_key, card_bytes).await?;
    tracing::info!(?seal_id, %agent_id, %uri, "AgentCard uploaded to OSS");

    // setAgentURI on chain — indexer's URIUpdated handler will observe
    // this and broadcast to subscribers, but we also emit immediately
    // so frontends don't wait for the indexer lag.
    if ctx.chain.token_uri(agent_id).await.ok().as_deref() != Some(uri.as_str()) {
        let tx_hash = ctx.chain.set_agent_uri(agent_id, uri.clone()).await?;
        tracing::info!(?tx_hash, %agent_id, "setAgentURI tx submitted");
    }

    ctx.deployments
        .set_agent_uri_and_card(seal_id, uri.clone(), agent_card)
        .await?;
    ctx.events
        .publish(WsEvent::AgentURIUpdated {
            seal_id,
            agent_id,
            agent_uri: uri,
        })
        .await?;

    // Phase 2 succeeded — agent is fully ready. Blank the whole iData
    // snapshot: it was only a pre-mint resume scratch, and now the
    // authoritative iData lives on chain (intelligentDatasOf/sealedKeysOf).
    // Keeping a copy here would go stale once the agent evolves its iData on
    // chain — exactly what caused the clone-from-stale-snapshot bug.
    // Best-effort: a leftover snapshot is wasted DB bytes, not a correctness
    // bug (all reads now go to chain or the resume job payload).
    if let Err(e) = ctx
        .deployments
        .update_i_data_artifacts(seal_id, Vec::new())
        .await
    {
        tracing::warn!(
            ?seal_id,
            error = %e,
            "failed to blank iData snapshot after phase 2 (non-fatal)"
        );
    }

    Ok(())
}

async fn run_storage_track(
    ctx: &Ctx,
    seal_id: SealId,
    artifacts: &[IDataArtifact],
) -> anyhow::Result<()> {
    let now = Utc::now();
    ctx.deployments
        .set_storage_stage(
            seal_id,
            StageStatus::Submitted {
                tx_hash: None,
                at: now,
            },
        )
        .await?;

    let mut last_tx = None;
    for (idx, art) in artifacts.iter().enumerate() {
        // Skip already-uploaded entries (resume case): empty ciphertext
        // means storage Confirmed cleared it. Re-running for a partially-
        // succeeded deploy lands here for the entries already on 0g
        // storage. (For the first deploy, all entries have ciphertext.)
        if art.ciphertext.is_empty() {
            continue;
        }
        let result = match ctx.storage.upload(art.ciphertext.to_vec()).await {
            Ok(r) => r,
            Err(e) => return fail_storage(ctx, seal_id, format!("upload[{idx}]: {e}")).await,
        };
        ctx.events
            .publish(WsEvent::StorageSubmitted {
                seal_id,
                tx_hash: result.submit_tx_hash,
            })
            .await?;
        last_tx = Some(result.submit_tx_hash);
    }

    // wait all uploads confirm (mock: instant; serial wait is fine for v0)
    if let Some(tx) = last_tx {
        if let Err(e) = ctx.storage.wait_confirm(tx).await {
            return fail_storage(ctx, seal_id, format!("upload confirmation: {e}")).await;
        }
    }

    let now = Utc::now();
    ctx.deployments
        .set_storage_stage(seal_id, StageStatus::Confirmed { at: now })
        .await?;
    ctx.events
        .publish(WsEvent::StorageConfirmed { seal_id })
        .await?;
    // NB: ciphertext is intentionally NOT cleared here. A storage retry
    // (e.g. via /retry after mint failure → re-run of run_storage_track)
    // needs the original bytes for any entry whose individual upload had
    // failed — re-encrypting from scratch would change the dataHash and
    // diverge from what mint already wrote on chain. The cleanup happens
    // at the tail of `run_phase2`, once the agent is fully ready.

    let _ = artifacts; // for future per-entry stage tracking
    Ok(())
}

async fn fail_storage(ctx: &Ctx, seal_id: SealId, reason: String) -> anyhow::Result<()> {
    let failed = StageStatus::Failed {
        at: Utc::now(),
        reason: reason.clone(),
    };
    ctx.deployments.set_storage_stage(seal_id, failed).await?;
    let now = load(ctx, seal_id).await?.storage_stage;
    if matches!(now, StageStatus::Confirmed { .. }) {
        tracing::warn!(?seal_id, %reason, "an upload reported a failure, but the agent runs with its data");
        return ctx
            .events
            .publish(WsEvent::StorageConfirmed { seal_id })
            .await;
    }
    ctx.events
        .publish(WsEvent::StorageFailed {
            seal_id,
            reason: reason.clone(),
        })
        .await?;
    anyhow::bail!(reason)
}

async fn run_mint_track(ctx: &Ctx, seal_id: SealId, params: MintParams) -> anyhow::Result<()> {
    let submit = match ctx.chain.register_with_seal(params).await {
        Ok(tx) => tx,
        Err(e) => {
            let now = Utc::now();
            let reason = format!("mint submit: {e}");
            ctx.deployments
                .set_mint_stage(
                    seal_id,
                    StageStatus::Failed {
                        at: now,
                        reason: reason.clone(),
                    },
                )
                .await?;
            ctx.events
                .publish(WsEvent::MintFailed {
                    seal_id,
                    reason: reason.clone(),
                })
                .await?;
            anyhow::bail!(reason);
        }
    };

    let now = Utc::now();
    ctx.deployments
        .set_mint_stage(
            seal_id,
            StageStatus::Submitted {
                tx_hash: Some(submit),
                at: now,
            },
        )
        .await?;
    ctx.events
        .publish(WsEvent::MintSubmitted {
            seal_id,
            tx_hash: submit,
        })
        .await?;

    finish_submitted_mint(ctx, seal_id, submit).await
}

/// Poll the known mint transaction; transport uncertainty must retain its
/// Submitted hash. Only a conclusive receipt may confirm or fail the stage.
async fn finish_submitted_mint(ctx: &Ctx, seal_id: SealId, submit: B256) -> anyhow::Result<()> {
    let receipt = ctx.chain.wait_receipt(submit).await.map_err(|err| {
        anyhow::anyhow!(
            "mint receipt for submitted transaction {submit:?} unavailable; \
             retaining Submitted, reconcile before retrying: {err:#}"
        )
    })?;
    match settle_mined_mint(ctx, seal_id, Some(submit), receipt).await? {
        None => Ok(()),
        Some(reason) => anyhow::bail!(reason),
    }
}

async fn run_container_track(
    ctx: &Ctx,
    seal_id: SealId,
    envelope: &SandboxEnvelope,
) -> anyhow::Result<()> {
    let target = ctx
        .deployments
        .get(seal_id)
        .await?
        .and_then(|d| d.sandbox_id);
    let principal = authorize_job(ctx, seal_id, envelope, LifecyclePermission::Provision).await?;
    let boot_ticket = attestor_shared::auth::status::new_boot_ticket();
    let generation = prepare_runtime_boot(
        ctx,
        seal_id,
        Some(attestor_shared::auth::status::binding_hash(&boot_ticket)),
        principal,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("new sandbox requires a boot generation"))?;
    anyhow::ensure!(
        ctx.deployments
            .transition_runtime(
                seal_id,
                target.as_deref(),
                Some(generation),
                StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now()
                },
                Some(Utc::now() + PROVISION_TIMEOUT),
                None,
            )
            .await?,
        "runtime authorization changed before create"
    );
    ctx.events
        .publish(WsEvent::ContainerStarting { seal_id })
        .await?;
    let resp = match ctx
        .sandbox
        .create(seal_id, envelope, Some(&boot_ticket))
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let now = Utc::now();
            // Container failed to come up. The identity track still finalizes
            // (agent minted → Offline, recoverable via Bring online), so this
            // isn't a hard deploy failure. Classify the reason by status so
            // the Offline banner tells the owner what to do: a transient
            // condition (balance gap, lock, rate limit, upstream hiccup) →
            // retry hint; anything else → the raw create error.
            let (_, reason) = create_failure_reason(&e, "deploy again", "sandbox create");
            tracing::warn!(?seal_id, error = %e, "the first sandbox was not made");
            if !ctx
                .deployments
                .transition_runtime(
                    seal_id,
                    target.as_deref(),
                    Some(generation),
                    StageStatus::Failed {
                        at: now,
                        reason: reason.clone(),
                    },
                    None,
                    None,
                )
                .await?
            {
                return Ok(());
            }
            ctx.events
                .publish(WsEvent::ContainerFailed {
                    seal_id,
                    reason: reason.clone(),
                })
                .await?;
            anyhow::bail!(reason);
        }
    };

    // A container without a persisted identity must not retain a live ticket.
    // Its first `/provision` must present the key the provider certified in
    // this response.
    warn_uncertified_create(seal_id, &resp);
    if let Err(e) = bind_created_runtime(
        ctx,
        seal_id,
        principal,
        &resp,
        generation,
        target.as_deref(),
    )
    .await
    {
        if binding_is_unavailable(&e) {
            ctx.events
                .publish(WsEvent::ContainerWarning {
                    seal_id,
                    reason: create_recovery_warning(&e, &resp.id),
                })
                .await?;
            return Err(e.context("accepted create awaiting recovery"));
        }
        let _ = ctx
            .deployments
            .transition_runtime(
                seal_id,
                target.as_deref(),
                Some(generation),
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "failed to persist sandbox ID".into(),
                },
                None,
                None,
            )
            .await;
        match cleanup_unbound_runtime(ctx, seal_id, &resp.id).await {
            Ok(()) => complete_denied_create(ctx, seal_id, generation, &resp.id).await,
            Err(cleanup) => {
                tracing::error!(?seal_id, sandbox_id = %resp.id, error = %cleanup, "unbound sandbox cleanup remains pending")
            }
        }
        return Err(e.context("persist sandbox ID"));
    }

    // Container will POST /status with "running" via api-server; that path
    // updates container_stage to Confirmed. Worker's job ends here.
    acknowledge_created_runtime(ctx, seal_id, generation, &resp.id).await;
    Ok(())
}

/// Run `job` while refreshing `job_id`'s liveness stamp every `every`.
/// `None`: a heartbeat found the job no longer running, because the reaper
/// failed it after missed beats (a stalled worker or a lost database
/// connection) and has settled its stages. The job is then dropped where it
/// stands, as if its worker had stopped there, so it changes nothing after
/// that settlement.
pub async fn run_heartbeating<F>(
    queue: Arc<dyn JobQueue>,
    job_id: JobId,
    every: std::time::Duration,
    job: F,
) -> Option<anyhow::Result<()>>
where
    F: std::future::Future<Output = anyhow::Result<()>>,
{
    let (lost_tx, lost_rx) = tokio::sync::oneshot::channel::<()>();
    let heartbeat = tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.tick().await; // the claim stamped the first beat
        loop {
            tick.tick().await;
            match queue.heartbeat(job_id).await {
                Ok(true) => {}
                Ok(false) => {
                    let _ = lost_tx.send(());
                    return;
                }
                Err(e) => tracing::warn!(error = %e, %job_id, "job heartbeat failed"),
            }
        }
    });
    struct EndsWithTheJob(tokio::task::JoinHandle<()>);
    impl Drop for EndsWithTheJob {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _ends_with_the_job = EndsWithTheJob(heartbeat);
    let out = tokio::select! {
        res = job => Some(res),
        Ok(()) = lost_rx => {
            tracing::warn!(%job_id, "job was reaped while running; stopped");
            None
        }
    };
    out
}

/// The reaped request's sentence in its agent's row, published too. A row
/// that cannot be written is tried again by the next reaping.
async fn tell_reaped_row(
    deployments: &dyn DeploymentRepo,
    events: &dyn EventBus,
    seal_id: SealId,
    verb: &str,
    reason: &str,
) -> bool {
    let words = format!("{verb} refused: {}", attestor_shared::without_addresses(reason));
    if let Err(e) = deployments
        .record_provision_error(seal_id, words.clone(), false, None)
        .await
    {
        tracing::warn!(?seal_id, error = %e, "writing a dropped request's row failed; retried next reaping");
        return false;
    }
    if let Err(e) = events
        .publish(WsEvent::ContainerWarning {
            seal_id,
            reason: words,
        })
        .await
    {
        tracing::warn!(?seal_id, error = %e, "publishing a refusal failed");
    }
    true
}

/// Step (b) of the worker sweep: reap, then settle each reaped job and
/// record it. A job whose settlement fails stays unrecorded, and `reap`
/// returns it again on the next sweep.
pub async fn reap_and_settle(
    queue: &dyn JobQueue,
    deployments: &dyn DeploymentRepo,
    events: &dyn EventBus,
    abandoned_after_secs: i64,
) {
    let reaped = match queue.reap(abandoned_after_secs).await {
        Ok(reaped) => reaped,
        Err(e) => {
            tracing::warn!(error = %e, "job reaper failed");
            return;
        }
    };
    for job in reaped {
        let job_id = job.id;
        if settle_reaped_job(deployments, events, job).await {
            if let Err(e) = queue.mark_reap_settled(job_id).await {
                tracing::warn!(error = %e, %job_id, "recording a reaped job's settlement failed");
            }
        }
    }
}

/// The queue's times are the database's, the row's are its writers': this far
/// apart they count as the same.
const CLOCKS_APART: chrono::Duration = chrono::Duration::seconds(5);

/// Whether the row tells by itself what became of a request that the worker
/// took at `taken_at` and died over. A start: the container's stage is open,
/// or was written since. A stop: the container stopped since. A reset: its new
/// boot was made since and the stage was written after that; until then the
/// old container goes on writing the stage, its goodbye included.
async fn the_row_went_on_of(
    deployments: &dyn DeploymentRepo,
    d: &Deployment,
    seal_id: SealId,
    verb: &str,
    taken_at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<bool> {
    let written_at = match d.container_stage {
        StageStatus::NotStarted => return Ok(false),
        StageStatus::Submitted { at, .. }
        | StageStatus::Confirmed { at }
        | StageStatus::Failed { at, .. }
        | StageStatus::Stopped { at, .. } => at,
    };
    let written_since = |then| written_at + CLOCKS_APART >= then;
    Ok(match verb {
        "stop" => {
            matches!(d.container_stage, StageStatus::Stopped { .. }) && written_since(taken_at)
        }
        "start" => match d.container_stage {
            StageStatus::Submitted { .. } => true,
            StageStatus::Stopped { at, .. } => at > taken_at,
            _ => written_since(taken_at),
        },
        _ => deployments
            .boot_authorization(seal_id)
            .await?
            .and_then(|boot| boot.ticket_issued_at)
            .and_then(|made| chrono::DateTime::from_timestamp(made, 0))
            .is_some_and(|made| made + CLOCKS_APART >= taken_at && written_since(made)),
    })
}

/// Says in the row that the worker died over a request, unless a later request
/// or the row itself tells what became of the agent.
async fn tell_cut_off(
    deployments: &dyn DeploymentRepo,
    events: &dyn EventBus,
    job: &ReapedJob,
    seal_id: SealId,
    verb: &str,
    words: &str,
) -> bool {
    if job.followed {
        return true;
    }
    if let Some(taken_at) = job.taken_at {
        let row = match deployments.get(seal_id).await {
            Ok(row) => row,
            Err(e) => {
                tracing::warn!(?seal_id, error = %e, "reading a reaped job's row failed; retried next sweep");
                return false;
            }
        };
        if let Some(row) = &row {
            match the_row_went_on_of(deployments, row, seal_id, verb, taken_at).await {
                Ok(true) => return true,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(?seal_id, error = %e, "reading a reaped job's row failed; retried next sweep");
                    return false;
                }
            }
            let told_already = row
                .last_provision_error_at
                .is_some_and(|at| at > taken_at)
                && row
                    .last_provision_error
                    .as_deref()
                    .is_some_and(|text| text.starts_with(&format!("{verb} refused: ")));
            if told_already {
                return true;
            }
        }
    }
    tell_reaped_row(deployments, events, seal_id, verb, words).await
}

pub async fn settle_reaped_job(
    deployments: &dyn DeploymentRepo,
    events: &dyn EventBus,
    job: ReapedJob,
) -> bool {
    tracing::warn!(job_id = %job.id, kind = ?job.kind, seal_id = ?job.seal_id, cause = ?job.cause, followed = job.followed, "job reaped");
    let Some(seal_id) = job.seal_id else {
        return true;
    };
    let verb = match job.kind.as_deref() {
        Some("sandbox_start") => Some("start"),
        Some("sandbox_stop") => Some("stop"),
        Some("sandbox_recreate") => Some("reset"),
        _ => None,
    };
    match job.cause {
        ReapCause::Expired => {
            if let Some(verb) = verb {
                if job.followed {
                    return true;
                }
                return tell_reaped_row(
                    deployments,
                    events,
                    seal_id,
                    verb,
                    "the request ran out before its turn came; sign it again",
                )
                .await;
            }
            let reason = "request expired before it ran — sign it again".to_string();
            if let Err(e) = events
                .publish(WsEvent::ContainerWarning { seal_id, reason })
                .await
            {
                tracing::warn!(?seal_id, error = %e, "publish ContainerWarning failed");
            }
        }
        ReapCause::Abandoned => {
            if verb == Some("stop") {
                return tell_cut_off(
                    deployments,
                    events,
                    &job,
                    seal_id,
                    "stop",
                    "the attestor was restarted while it was at it; sign it again",
                )
                .await;
            }
            let completes = job
                .kind
                .as_deref()
                .is_some_and(JobPayload::completes_identity);
            let reason = "interrupted: the worker stopped before the job finished — retry";
            match settle_open_stages(deployments, events, seal_id, completes, reason.into()).await {
                Ok(settled) => {
                    tracing::info!(?seal_id, ?settled, "abandoned job's stages settled");
                    let settled_anything = settled.storage_failed
                        || settled.mint_failed
                        || settled.container_deadline_set;
                    if let (false, Some(verb)) = (settled_anything, verb) {
                        let words = if verb == "reset" {
                            "the attestor was restarted while it was at it; look at the agent and reset it again"
                        } else {
                            "the attestor was restarted while it was at it; sign it again"
                        };
                        return tell_cut_off(deployments, events, &job, seal_id, verb, words).await;
                    }
                }
                Err(e) => {
                    tracing::warn!(?seal_id, error = %e, "settling an abandoned job's stages failed; retried next sweep");
                    return false;
                }
            }
        }
    }
    true
}

async fn settle_open_stages(
    deployments: &dyn DeploymentRepo,
    events: &dyn EventBus,
    seal_id: SealId,
    completes_identity: bool,
    reason: String,
) -> anyhow::Result<AbandonedStages> {
    let now = Utc::now();
    let settled = deployments
        .resolve_abandoned_stages(
            seal_id,
            completes_identity,
            reason.clone(),
            now,
            now + PROVISION_TIMEOUT,
        )
        .await?;
    let mut failed = Vec::new();
    if settled.storage_failed {
        failed.push(WsEvent::StorageFailed {
            seal_id,
            reason: reason.clone(),
        });
    }
    if settled.mint_failed {
        failed.push(WsEvent::MintFailed { seal_id, reason });
    }
    for event in failed {
        if let Err(e) = events.publish(event).await {
            tracing::warn!(?seal_id, error = %e, "publish stage failure failed");
        }
    }
    Ok(settled)
}

#[cfg(test)]
pub(crate) mod tests {
    use attestor_shared::hybrid_kem;
    use super::*;
    use alloy::primitives::{Address, B256, U256};
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::events::WsEvent;
    use attestor_shared::mocks::{
        ConfigurableChain, ConfigurableSandbox, ConfigurableStorage, InMemoryDeploymentRepo,
        InMemoryEventBus,
    };
    use attestor_shared::oss::OssClient;
    use attestor_shared::{
        derive_phase, Config, Deployment, DeploymentPhase, DeploymentRepo, IDataArtifact,
        SandboxEnvelope, StorageRoot,
    };
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use chrono::Utc;
    use std::sync::atomic::Ordering;
    use std::sync::Mutex;

    // ── Test fixtures ─────────────────────────────────────────────────

    pub(crate) fn test_config() -> Config {
        Config {
            chain_rpc: "http://localhost:0".into(),
            chain_id: 1,
            agentic_id_addr: Address::ZERO,
            canonical_addr: Address::ZERO,
            tapp_registry_addr: Address::ZERO,
            storage_indexer: "indexer.example".into(),
            sandbox_endpoint: "http://localhost:0".into(),
            mock_sandbox: true,
            attestor_public_url: String::new(),
            db_url: String::new(),
            bind: "0.0.0.0:0".into(),
            job_retention_seconds: 3600,
            mock_tee: true,
            mock_app_private_key: None,
            mock_app_eth_address: None,
            mock_kms: true,
            mock_app_secret: None,
            mock_storage: true,
            tapp_ip: "127.0.0.1".into(),
            tapp_port: 0,
            app_id: None,
            kms_app_id: None,
            sandbox_app_id: None,
            sandbox_provider_addr: None,
            sandbox_serving_addr: None,
            sandbox_broker: None,
            storage_accounts: None,
            reputation_registry_addr: None,
            verified_feedback_addr: None,
            feedback_batcher_addr: None,
            clone_gate_addr: None,
            standard_clone_authorizer_addr: None,
            tee_data_verifier_addr: None,
            console_enabled: true,
            console_origins: vec![],
            secret_env_enabled: false,
            pq_keys_enabled: false,
            pq_data_keys_enabled: false,

            cli_latest: String::new(),
            cli_notes: String::new(),
            releases_file: String::new(),
            sandbox_snapshot: "0g-test-sealed".into(),
            sandbox_public_ports: vec![],
            frameworks: vec![attestor_shared::Framework {
                name: "0g-harness".into(),
                image: None,
            }],
            tapp_socket: None,
            chain_priority_fee_gwei: 2,
            chain_max_fee_gwei: 10,
            indexer_start_block: None,
            oss_key_prefix: "test".into(),
            sandbox_proxy_addr: "h.local:80".into(),
            agent_serve_port: 8080,
            agent_serve_path: "/result".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    struct TestCtx {
        ctx: Ctx,
        chain: Arc<ConfigurableChain>,
        storage: Arc<ConfigurableStorage>,
        sandbox: Arc<ConfigurableSandbox>,
        deployments: Arc<InMemoryDeploymentRepo>,
        events: Arc<InMemoryEventBus>,
    }

    fn make_test_ctx() -> TestCtx {
        let crypto = Arc::new(RealCrypto::new_for_test([0u8; 32]));
        let chain = Arc::new(ConfigurableChain::new());
        let storage = Arc::new(ConfigurableStorage::new("indexer.example"));
        let sandbox = Arc::new(ConfigurableSandbox::new());
        let deployments = Arc::new(InMemoryDeploymentRepo::new());
        let events = Arc::new(InMemoryEventBus::new());
        let oss = OssClient::for_test();

        let ctx = Ctx {
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            cfg: test_config(),
            crypto,
            chain: chain.clone(),
            storage: storage.clone(),
            sandbox: sandbox.clone(),
            deployments: deployments.clone(),
            events: events.clone(),
            oss,
            credentials: Arc::new(
                attestor_shared::credentials_repo::InMemoryCredentialRepo::default(),
            ),
            runtime_creates: attestor_shared::runtime_creates::in_memory(),
            placements: attestor_shared::broker::in_memory_placements(),
            ways: std::sync::Arc::new(attestor_shared::sandbox_ways::SandboxWays::deposit_only(
                sandbox.clone(),
            )),
            notes: attestor_shared::placements::InMemoryCreateNotes::new(),
            placement_queries: attestor_shared::placements::PlacementsMirror::new(),
        };
        TestCtx {
            ctx,
            chain,
            storage,
            sandbox,
            deployments,
            events,
        }
    }

    /// The transaction is mined by the underlying mock, but the first
    /// receipt request fails just like a transient RPC transport timeout.
    /// Subsequent requests can read the original transaction's receipt.
    struct ReceiptErrorOnceChain {
        inner: Arc<ConfigurableChain>,
        receipt_hashes: std::sync::Mutex<Vec<B256>>,
        receipt_unavailable: std::sync::atomic::AtomicBool,
        receipt_override: std::sync::Mutex<Option<attestor_shared::ReceiptSummary>>,
        clone_calls: std::sync::atomic::AtomicU64,
    }

    #[async_trait::async_trait]
    impl ChainClient for ReceiptErrorOnceChain {
        async fn register_with_seal(&self, params: MintParams) -> anyhow::Result<B256> {
            self.inner.register_with_seal(params).await
        }

        async fn wait_receipt(
            &self,
            tx_hash: B256,
        ) -> anyhow::Result<attestor_shared::ReceiptSummary> {
            let first_request = {
                let mut hashes = self.receipt_hashes.lock().unwrap();
                hashes.push(tx_hash);
                hashes.len() == 1
            };
            if first_request {
                anyhow::bail!("simulated receipt RPC timeout after successful broadcast");
            }
            if self.receipt_unavailable.load(Ordering::SeqCst) {
                anyhow::bail!("simulated receipt still unavailable");
            }
            if let Some(receipt) = self.receipt_override.lock().unwrap().clone() {
                return Ok(receipt);
            }
            self.inner.wait_receipt(tx_hash).await
        }

        async fn get_agent_id_by_seal_id(
            &self,
            seal_id: SealId,
        ) -> anyhow::Result<Option<AgentId>> {
            self.inner.get_agent_id_by_seal_id(seal_id).await
        }

        async fn owner_of(&self, agent_id: AgentId) -> anyhow::Result<Address> {
            self.inner.owner_of(agent_id).await
        }

        async fn is_valid_framework_hash(&self, hash: B256) -> anyhow::Result<bool> {
            self.inner.is_valid_framework_hash(hash).await
        }

        async fn is_trusted_attestor(&self, addr: Address) -> anyhow::Result<bool> {
            self.inner.is_trusted_attestor(addr).await
        }

        async fn identity_registry_of(&self, registry: Address) -> anyhow::Result<Address> {
            self.inner.identity_registry_of(registry).await
        }

        async fn is_acknowledged(
            &self,
            registry: Address,
            user: Address,
            app_id: &str,
        ) -> anyhow::Result<bool> {
            self.inner.is_acknowledged(registry, user, app_id).await
        }

        async fn sandbox_balance(
            &self,
            serving: Address,
            user: Address,
            provider: Address,
        ) -> anyhow::Result<U256> {
            self.inner.sandbox_balance(serving, user, provider).await
        }

        async fn token_uri(&self, agent_id: AgentId) -> anyhow::Result<String> {
            self.inner.token_uri(agent_id).await
        }

        async fn intelligent_datas_of(
            &self,
            agent_id: AgentId,
        ) -> anyhow::Result<Vec<IntelligentData>> {
            self.inner.intelligent_datas_of(agent_id).await
        }

        async fn sealed_keys_of(&self, agent_id: AgentId) -> anyhow::Result<Vec<Bytes>> {
            self.inner.sealed_keys_of(agent_id).await
        }

        async fn clone_authorizer_of(&self, agent_id: AgentId) -> anyhow::Result<Address> {
            self.inner.clone_authorizer_of(agent_id).await
        }

        async fn can_clone(
            &self,
            authorizer: Address,
            source: AgentId,
            target: Address,
            caller: Address,
            data: Bytes,
        ) -> anyhow::Result<bool> {
            self.inner
                .can_clone(authorizer, source, target, caller, data)
                .await
        }

        async fn clone_from(&self, params: CloneFromParams) -> anyhow::Result<B256> {
            self.clone_calls.fetch_add(1, Ordering::SeqCst);
            ChainClient::clone_from(self.inner.as_ref(), params).await
        }

        async fn set_agent_uri(&self, agent_id: AgentId, uri: String) -> anyhow::Result<B256> {
            self.inner.set_agent_uri(agent_id, uri).await
        }
    }

    /// WYSIWYS: handle_deploy mints i_data verbatim, so tests feed it the
    /// same two-entry shape clients build (binding + persona).
    fn default_test_i_data() -> Vec<IDataInput> {
        vec![
            IDataInput {
                role: "framework".into(),
                plaintext: serde_json::json!({"name": "openclaw", "schema_version": 1}),
                extra: Default::default(),
            },
            IDataInput {
                role: "persona".into(),
                plaintext: serde_json::json!({"system_prompt": "You are Sage. DeFi helper\n"}),
                extra: Default::default(),
            },
        ]
    }

    fn dummy_seal() -> SealId {
        B256::repeat_byte(0x77)
    }

    fn artifact_with_ciphertext(byte: u8) -> IDataArtifact {
        IDataArtifact {
            role: "config".into(),
            description: "{}".into(),
            storage_root: StorageRoot {
                root_hash: B256::repeat_byte(byte),
                indexer: "indexer.example".into(),
                size: 32,
            },
            sealed_key: Bytes::from_static(b"sealed"),
            data_hash: B256::repeat_byte(byte),
            ciphertext: Bytes::from(vec![byte; 32]),
        }
    }

    fn cleared_artifact(byte: u8) -> IDataArtifact {
        IDataArtifact {
            ciphertext: Bytes::new(),
            ..artifact_with_ciphertext(byte)
        }
    }

    /// Stamp the seeded deployment with a stub agent_card matching what
    /// `handle_deploy` writes pre-track. Resume tests need this so that
    /// `read_stub_card` can pull name/description/image during phase 2
    /// reconstruction.
    fn write_stub_card(repo: &InMemoryDeploymentRepo, seal: SealId, name: &str) {
        let mut g = repo.by_seal.lock().unwrap();
        let d = g.get_mut(&seal).unwrap();
        d.agent_card = serde_json::json!({
            "name": name,
            "description": "test agent",
            "image": null,
        });
    }

    fn seed_deployment(
        repo: &InMemoryDeploymentRepo,
        seal_id: SealId,
        i_data: Vec<IDataArtifact>,
        storage_stage: StageStatus,
        mint_stage: StageStatus,
        agent_id: Option<AgentId>,
        sandbox_id: Option<String>,
    ) {
        let now = Utc::now();
        let d = Deployment {
            seal_id,
            agent_seal_addr: Address::from([0x55; 20]),
            owner: Address::from([0x66; 20]),
            agent_id,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data,
            framework: None,
            clone_params: None,
            phase: derive_phase(&storage_stage, &mint_stage, &StageStatus::NotStarted),
            storage_stage,
            mint_stage,
            container_stage: StageStatus::NotStarted,
            sandbox_id,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        };
        repo.seed(d);
    }

    /// A clone row whose mint failed, carrying the persisted retry recipe
    /// (issue #147). owner = the clone's target.
    fn seed_failed_clone_row(
        repo: &InMemoryDeploymentRepo,
        seal_id: SealId,
        agent_seal_addr: Address,
        owner: Address,
        source_seal_id: SealId,
        authorization: JobCloneAuth,
    ) {
        let now = Utc::now();
        repo.seed(Deployment {
            seal_id,
            agent_seal_addr,
            owner,
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: Some(CloneRetryParams {
                source_seal_id,
                name: "Sage".into(),
                description: "d".into(),
                image: None,
                authorization,
                owner_signer: None,
            }),
            phase: derive_phase(
                &StageStatus::Confirmed { at: now },
                &StageStatus::Failed {
                    at: now,
                    reason: "receiver rejected".into(),
                },
                &StageStatus::NotStarted,
            ),
            storage_stage: StageStatus::Confirmed { at: now },
            mint_stage: StageStatus::Failed {
                at: now,
                reason: "receiver rejected".into(),
            },
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        });
    }

    const OP_OWNER_KEY: [u8; 32] = [0x11; 32];
    const OP_KEY: [u8; 32] = [0x22; 32];

    fn sign_operator_json(key: [u8; 32], value: serde_json::Value) -> SandboxEnvelope {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        let signer = PrivateKeySigner::from_bytes(&B256::from(key)).unwrap();
        let bytes = serde_json::to_vec(&value).unwrap();
        let digest = attestor_shared::sandbox::eip191_digest(&bytes);
        let sig: Vec<u8> = signer.sign_hash_sync(&B256::from(digest)).unwrap().into();
        SandboxEnvelope {
            wallet_address: signer.address(),
            signed_message_b64: B64.encode(bytes),
            wallet_signature: Bytes::from(sig),
        }
    }

    async fn install_operator(
        t: &TestCtx,
        base: i64,
        operator: Option<Address>,
        recreate: bool,
        expires: i64,
    ) -> i64 {
        use attestor_shared::auth::operator::OperatorGrant;
        let d = t.deployments.get(dummy_seal()).await.unwrap().unwrap();
        let checkpoint = t.ctx.chain.operator_checkpoint().await.ok();
        let proof = sign_operator_json(
            OP_OWNER_KEY,
            serde_json::json!({
                "domain": "AgenticID.Operator.v1", "chain_id": t.ctx.cfg.chain_id,
                "contract": t.ctx.cfg.agentic_id_addr, "seal_id": dummy_seal(),
                "owner": d.owner, "base_version": base, "operator": operator,
                "allow_recreate": recreate, "expires_at": expires, "issued_at": Utc::now().timestamp(),
                "checkpoint": checkpoint,
            }),
        );
        let mut grant = OperatorGrant {
            version: base + 1,
            owner: d.owner,
            signed_message_b64: proof.signed_message_b64,
            signature: proof.wallet_signature,
            checkpoint_acceptance: None,
        };
        if operator.is_some() && checkpoint.is_some() {
            grant.checkpoint_acceptance = Some(
                attestor_shared::auth::operator::checkpoint_acceptance_digest(&grant).unwrap(),
            );
        }
        t.deployments
            .compare_and_swap_operator(dummy_seal(), base, grant)
            .await
            .unwrap()
            .unwrap()
            .version
    }

    async fn operator_fixture() -> (TestCtx, Address, Address) {
        let mut t = make_test_ctx();
        let owner = sign_operator_json(OP_OWNER_KEY, serde_json::json!({})).wallet_address;
        let operator = sign_operator_json(OP_KEY, serde_json::json!({})).wallet_address;
        let chain = Arc::new(attestor_shared::mocks::MockChain::new());
        chain.set_owner_of(owner);
        t.ctx.chain = chain;
        seed_deployment(
            &t.deployments,
            dummy_seal(),
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(42)),
            None,
        );
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            let d = rows.get_mut(&dummy_seal()).unwrap();
            d.owner = owner;
            d.framework = Some("openclaw".into());
        }
        *t.sandbox.create_container_pubkey.lock().unwrap() = Some(
            hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap(),
        );
        install_operator(&t, 0, Some(operator), false, 0).await;
        (t, owner, operator)
    }

    fn operator_envelope(
        t: &TestCtx,
        action: &str,
        resource: &str,
        version: i64,
    ) -> SandboxEnvelope {
        sign_operator_json(
            OP_KEY,
            serde_json::json!({
                "action": action,
                "agentic_id": {"chain_id": t.ctx.cfg.chain_id, "contract": t.ctx.cfg.agentic_id_addr,
                    "seal_id": dummy_seal(), "operator_version": version},
                "expires_at": Utc::now().timestamp()+180,
                "nonce": "worker-operator-test",
                "payload": if action == "create" { serde_json::json!({"snapshot": t.ctx.cfg.sandbox_snapshot, "sealed": true}) } else { serde_json::json!({}) },
                "provider": Address::repeat_byte(9), "resource_id": resource,
            }),
        )
    }

    #[tokio::test]
    async fn operator_create_completion_survives_request_expiry_but_not_revocation() {
        let (t, owner, operator) = operator_fixture().await;
        let seal = dummy_seal();
        let mut canonical = attestor_shared::sandbox::verify_envelope(
            &operator_envelope(&t, "create", "", 1),
            t.ctx.crypto.as_ref(),
        )
        .unwrap();
        canonical.expires_at = Utc::now().timestamp() + 2;
        let envelope = sign_operator_json(OP_KEY, serde_json::to_value(canonical).unwrap());
        let principal = authorize_job(&t.ctx, seal, &envelope, LifecyclePermission::Provision)
            .await
            .unwrap();
        assert_eq!(principal.owner, owner);
        assert_eq!(principal.actor, operator);
        let generation = prepare_runtime_boot(&t.ctx, seal, Some([7; 32]), principal)
            .await
            .unwrap()
            .unwrap();
        let response = t.ctx.sandbox.create(seal, &envelope, None).await.unwrap();
        // The provider has accepted the request; only its response/persistence
        // is delayed beyond the signed envelope's validity window.
        tokio::time::sleep(std::time::Duration::from_millis(2050)).await;
        assert!(
            authorize_job(&t.ctx, seal, &envelope, LifecyclePermission::Provision)
                .await
                .is_err(),
            "an expired request cannot start new work"
        );
        bind_created_runtime(&t.ctx, seal, principal, &response, generation, None)
            .await
            .expect("accepted create may finish after its request expires");
        assert_eq!(
            t.deployments
                .get(seal)
                .await
                .unwrap()
                .unwrap()
                .sandbox_id
                .as_deref(),
            Some(response.id.as_str())
        );
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);

        // Request expiry is different from losing the delegation: revocation
        // must still prevent this same paid response from renewing authority.
        install_operator(&t, 1, None, false, 0).await;
        assert!(
            bind_created_runtime(&t.ctx, seal, principal, &response, generation, None)
                .await
                .is_err()
        );
        assert!(t
            .deployments
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .sandbox_id
            .is_none());
    }

    #[test]
    fn only_the_revocation_fence_counts_as_revoked_during_create() {
        let fence: anyhow::Error =
            CreateBindError::Denied(anyhow::anyhow!(AUTHORIZATION_CHANGED_DURING_CREATE)).into();
        assert!(is_revoked_during_create(
            &fence.context("persist new sandbox ID")
        ));
        let other_denial: anyhow::Error =
            CreateBindError::Denied(anyhow::anyhow!("operator authorization expired")).into();
        assert!(!is_revoked_during_create(
            &other_denial.context("persist new sandbox ID")
        ));
        let unavailable: anyhow::Error =
            CreateBindError::Unavailable(anyhow::anyhow!(AUTHORIZATION_CHANGED_DURING_CREATE))
                .into();
        assert!(!is_revoked_during_create(&unavailable));
        assert!(!is_revoked_during_create(&anyhow::anyhow!(
            "sandbox authorization changed during create"
        )));
    }

    #[tokio::test]
    async fn operator_grant_expiring_during_create_retires_the_unbound_sandbox() {
        let (t, _, operator) = operator_fixture().await;
        let seal = dummy_seal();
        install_operator(&t, 1, Some(operator), false, Utc::now().timestamp() + 2).await;
        t.sandbox.create_delay_ms.store(2050, Ordering::SeqCst);
        let error = run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: seal,
                sandbox_envelope: operator_envelope(&t, "create", "", 2),
            },
        )
        .await
        .expect_err("the owner grant expires while create is in flight");
        assert!(
            error.to_string().contains("persist new sandbox ID"),
            "{error:#}"
        );
        assert!(format!("{error:#}").contains("expired"), "{error:#}");
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 1);
        let deployment = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(deployment.sandbox_id.is_none());
        assert!(matches!(
            deployment.container_stage,
            StageStatus::Failed { .. }
        ));
        assert!(
            !t.deployments
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
    }

    struct UnavailableCreateJournal;
    #[async_trait::async_trait]
    impl RuntimeCreateRepo for UnavailableCreateJournal {
        async fn record(&self, _: &PendingRuntimeCreate) -> anyhow::Result<()> {
            anyhow::bail!("journal unavailable")
        }
        async fn pending(&self) -> anyhow::Result<Vec<PendingRuntimeCreate>> {
            Ok(Vec::new())
        }
        async fn has_pending(&self, _: SealId, _: i64) -> anyhow::Result<bool> {
            Ok(false)
        }
        async fn mark_attempt(&self, _: &PendingRuntimeCreate) -> anyhow::Result<()> {
            Ok(())
        }
        async fn complete_key(&self, _: SealId, _: i64, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_create_journal_preserves_compute_and_reports_manual_recovery() {
        let (mut t, _, _) = operator_fixture().await;
        t.ctx.runtime_creates = Arc::new(UnavailableCreateJournal);
        run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "create", "", 1),
            },
        )
        .await
        .expect_err("an unpersisted result requires attestor admin recovery");
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            t.deployments
                .get(dummy_seal())
                .await
                .unwrap()
                .unwrap()
                .container_stage,
            StageStatus::Submitted { .. }
        ));
        assert!(t.events.events.lock().unwrap().iter().any(|event|
            matches!(event, WsEvent::ContainerWarning { reason, .. } if reason.contains("attestor admin intervention"))));
    }

    #[tokio::test(start_paused = true)]
    async fn transient_create_binding_write_is_retried_without_another_paid_create() {
        let (t, _, _) = operator_fixture().await;
        t.deployments
            .fail_set_sandbox_id
            .store(true, Ordering::SeqCst);
        let repo = t.deployments.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            repo.fail_set_sandbox_id.store(false, Ordering::SeqCst);
        });
        run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "create", "", 1),
            },
        )
        .await
        .expect("transient persistence failure is retried on the same response");
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert!(t
            .deployments
            .get(dummy_seal())
            .await
            .unwrap()
            .unwrap()
            .sandbox_id
            .is_some());
        assert!(t.ctx.runtime_creates.pending().await.unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_create_verification_is_durable_and_recovery_never_recreates() {
        for revoke in [false, true] {
            let (mut t, owner, _) = operator_fixture().await;
            let chain = Arc::new(attestor_shared::mocks::MockChain::new());
            chain.set_owner_of(owner);
            t.ctx.chain = chain.clone();
            t.sandbox.create_delay_ms.store(100, Ordering::SeqCst);
            let outage = chain.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                outage.set_checkpoint_canonical_failure(true);
            });
            let error = run(
                &t.ctx,
                JobPayload::SandboxRecreate {
                    seal_id: dummy_seal(),
                    sandbox_envelope: operator_envelope(&t, "create", "", 1),
                },
            )
            .await
            .expect_err("exhausted availability retries defer the accepted result");
            assert!(format!("{error:#}").contains("awaiting recovery"));
            assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
            assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
            assert_eq!(t.ctx.runtime_creates.pending().await.unwrap().len(), 1);
            assert!(matches!(
                t.deployments
                    .get(dummy_seal())
                    .await
                    .unwrap()
                    .unwrap()
                    .container_stage,
                StageStatus::Submitted { .. }
            ));
            chain.set_checkpoint_canonical_failure(false);
            if revoke {
                install_operator(&t, 1, None, false, 0).await;
                assert_eq!(recover_created_runtimes(&t.ctx).await.unwrap(), 0);
                assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 1);
                assert!(t
                    .deployments
                    .get(dummy_seal())
                    .await
                    .unwrap()
                    .unwrap()
                    .sandbox_id
                    .is_none());
            } else {
                // A retry cannot pay for a second create while the first
                // accepted response is still waiting for authority verification.
                run(
                    &t.ctx,
                    JobPayload::SandboxRecreate {
                        seal_id: dummy_seal(),
                        sandbox_envelope: operator_envelope(&t, "create", "", 1),
                    },
                )
                .await
                .unwrap();
                assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
                assert_eq!(recover_created_runtimes(&t.ctx).await.unwrap(), 1);
                assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
                assert!(t
                    .deployments
                    .get(dummy_seal())
                    .await
                    .unwrap()
                    .unwrap()
                    .sandbox_id
                    .is_some());
            }
            assert!(t.ctx.runtime_creates.pending().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn accepted_result_acknowledgement_cannot_delete_a_later_stopped_binding() {
        let (t, owner, operator) = operator_fixture().await;
        run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "create", "", 1),
            },
        )
        .await
        .unwrap();
        let boot = t
            .deployments
            .boot_authorization(dummy_seal())
            .await
            .unwrap()
            .unwrap();
        let result = PendingRuntimeCreate {
            seal_id: dummy_seal(),
            generation: boot.generation,
            sandbox_id: boot.sandbox_id.clone().unwrap(),
            container_pubkey: boot.container_pubkey,
            owner,
            actor: operator,
            operator_version: Some(1),
            old_sandbox_id: None,
        };
        t.ctx.runtime_creates.record(&result).await.unwrap();
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "stop", &result.sandbox_id, 1),
            delegation: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(recover_created_runtimes(&t.ctx).await.unwrap(), 1);
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            t.deployments
                .get(dummy_seal())
                .await
                .unwrap()
                .unwrap()
                .container_stage,
            StageStatus::Stopped { .. }
        ));
        assert!(t.ctx.runtime_creates.pending().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn operator_funded_provision_stop_resume_preserves_nft_owner() {
        let (t, owner, operator) = operator_fixture().await;
        run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "create", "", 1),
            },
        )
        .await
        .unwrap();
        let d = t.deployments.get(dummy_seal()).await.unwrap().unwrap();
        assert_eq!(d.owner, owner);
        let id = d.sandbox_id.clone().unwrap();
        let first = t
            .deployments
            .boot_authorization(dummy_seal())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.owner, Some(owner));
        assert_eq!(first.operator, Some(operator));
        assert_eq!(first.operator_version, Some(1));
        attestor_shared::auth::operator::validate_boot_operator(
            t.ctx.chain.as_ref(),
            t.ctx.crypto.as_ref(),
            t.deployments.as_ref(),
            t.ctx.cfg.chain_id,
            t.ctx.cfg.agentic_id_addr,
            &d,
            &first,
        )
        .await
        .unwrap();
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "stop", &id, 1),
            delegation: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            t.deployments
                .get(dummy_seal())
                .await
                .unwrap()
                .unwrap()
                .container_stage,
            StageStatus::Stopped { .. }
        ));
        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "start", &id, 1),
            delegation: None,
            },
        )
        .await
        .unwrap();
        let resumed = t
            .deployments
            .boot_authorization(dummy_seal())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resumed.owner, Some(owner));
        assert_eq!(resumed.operator, Some(operator));
        assert!(resumed.generation > first.generation);
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operator_old_queued_create_stays_revoked_after_same_wallet_regrant() {
        let (t, _, operator) = operator_fixture().await;
        let queued = operator_envelope(&t, "create", "", 1);
        install_operator(&t, 1, None, false, 0).await;
        install_operator(&t, 2, Some(operator), false, 0).await;
        let err = run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: queued,
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("version mismatch"), "{err:#}");
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn operator_cross_agent_scope_and_recreate_permission_are_enforced() {
        let (t, _, _) = operator_fixture().await;
        let envelope = operator_envelope(&t, "create", "", 1);
        let mut value: serde_json::Value =
            serde_json::from_slice(&B64.decode(&envelope.signed_message_b64).unwrap()).unwrap();
        value["agentic_id"]["seal_id"] = serde_json::json!(B256::repeat_byte(5));
        let err = run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: sign_operator_json(OP_KEY, value),
            },
        )
        .await
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("agent or authorization version mismatch"));
        run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: envelope.clone(),
            },
        )
        .await
        .unwrap();
        let err = run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: envelope,
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not authorized to recreate"));
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operator_revocation_fences_provision_and_cleanup_retries_without_harming_replacement()
    {
        let (t, _, operator) = operator_fixture().await;
        run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "create", "", 1),
            },
        )
        .await
        .unwrap();
        let prior = t
            .deployments
            .boot_authorization(dummy_seal())
            .await
            .unwrap()
            .unwrap();
        let old_id = t
            .deployments
            .get(dummy_seal())
            .await
            .unwrap()
            .unwrap()
            .sandbox_id
            .unwrap();
        install_operator(&t, 1, None, false, 0).await;
        let retired = t.deployments.get(dummy_seal()).await.unwrap().unwrap();
        assert!(retired.sandbox_id.is_none());
        assert!(attestor_shared::auth::operator::validate_boot_operator(
            t.ctx.chain.as_ref(),
            t.ctx.crypto.as_ref(),
            t.deployments.as_ref(),
            t.ctx.cfg.chain_id,
            t.ctx.cfg.agentic_id_addr,
            &retired,
            &prior
        )
        .await
        .is_err());
        t.sandbox.admin_delete_fails.store(true, Ordering::SeqCst);
        let (stops, deletes) = (&t.sandbox.app_stop_calls, &t.sandbox.admin_delete_calls);
        let before = stops.load(Ordering::SeqCst);
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 0);
        assert_eq!(
            (stops.load(Ordering::SeqCst), deletes.load(Ordering::SeqCst)),
            (before + 1, 0),
            "it saves first"
        );
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 0);
        assert_eq!(deletes.load(Ordering::SeqCst), 1);
        assert_eq!(
            t.deployments
                .pending_operator_teardowns()
                .await
                .unwrap()
                .len(),
            1
        );
        install_operator(&t, 2, Some(operator), false, 0).await;
        *t.sandbox.create_id.lock().unwrap() = "replacement-sandbox".into();
        run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: dummy_seal(),
                sandbox_envelope: operator_envelope(&t, "create", "", 3),
            },
        )
        .await
        .unwrap();
        t.sandbox.admin_delete_fails.store(false, Ordering::SeqCst);
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 1);
        assert_eq!(
            t.sandbox.last_admin_delete_id.lock().unwrap().as_deref(),
            Some(old_id.as_str())
        );
        assert_eq!(
            t.deployments
                .get(dummy_seal())
                .await
                .unwrap()
                .unwrap()
                .sandbox_id
                .as_deref(),
            Some("replacement-sandbox")
        );
        assert!(t
            .deployments
            .pending_operator_teardowns()
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn a_retired_sandbox_that_cannot_be_told_to_stop_is_deleted_all_the_same() {
        let (t, _, _) = operator_fixture().await;
        t.deployments
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&dummy_seal())
            .unwrap()
            .sandbox_id = Some("sb-gone".into());
        install_operator(&t, 1, None, false, 0).await;
        t.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 1);
        assert_eq!(t.sandbox.last_admin_delete_id.lock().unwrap().as_deref(), Some("sb-gone"));
    }

    fn dummy_envelope(action: &str) -> SandboxEnvelope {
        dummy_envelope_for(action, "")
    }

    /// [`dummy_envelope`] naming `resource_id`, the sandbox a start or stop
    /// acts on.
    fn dummy_envelope_for(action: &str, resource_id: &str) -> SandboxEnvelope {
        let canonical = serde_json::json!({
            "action": action,
            "expires_at": 9_999_999_999_i64,
            "nonce": "00000000000000000000000000000000",
            "payload": {"snapshot": "stub"},
            "resource_id": resource_id,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap();
        SandboxEnvelope {
            wallet_address: Address::ZERO,
            signed_message_b64: B64.encode(&bytes),
            wallet_signature: Bytes::new(),
        }
    }

    // ── handle_deploy: identity vs runtime split ──────────────────────

    #[tokio::test]
    async fn deploy_finalizes_identity_when_container_create_fails() {
        // Container create fails, but storage + mint succeed. Identity is
        // independent of the runtime, so the agent must still be minted +
        // carded (setAgentURI once), land Offline, and carry a card with an
        // empty url. Recoverable via Bring online — NOT a failed deploy.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        t.sandbox.create_fails.store(true, Ordering::SeqCst);

        handle_deploy(
            &t.ctx,
            seal,
            Address::from([0x66; 20]),
            default_test_i_data(),
            "Sage".to_string(),
            "DeFi helper".to_string(),
            None,
            Some(dummy_envelope("create")),
            false,
        )
        .await
        .expect("deploy must succeed despite a container failure");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        // Identity finalized.
        assert!(d.agent_id.is_some(), "agent must be minted");
        assert!(
            !d.agent_uri.is_empty(),
            "agent_uri (stable OSS key) must be written"
        );
        assert_eq!(
            t.chain.set_uri_calls.load(Ordering::SeqCst),
            1,
            "setAgentURI must run exactly once"
        );
        // Runtime failed → Offline, card url empty.
        assert!(
            matches!(d.container_stage, StageStatus::Failed { .. }),
            "container stage must be Failed"
        );
        assert_eq!(
            d.phase,
            DeploymentPhase::Offline,
            "minted + container failed = Offline"
        );
        assert_eq!(
            d.agent_card.get("url").and_then(|v| v.as_str()),
            Some(""),
            "card url must be empty with no sandbox"
        );
    }

    #[tokio::test]
    async fn an_owner_reads_that_the_provider_has_no_room() {
        let no_room = (
            r#"{"error":"this provider has no room for another sandbox right now"}"#,
            "has no room for another sandbox right now — stopping one of your running agents can make room, or try again later",
        );
        let full_disk = (
            r#"{"error":"this provider's disk is nearly full and it is not taking new sandboxes; try again later or use another provider"}"#,
            "disk is nearly full and it takes no new sandboxes right now — try again later",
        );
        for (recreate, (refusal, told)) in [(false, no_room), (true, no_room), (false, full_disk), (true, full_disk)] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            let stage = || if recreate { StageStatus::Confirmed { at: Utc::now() } } else { StageStatus::NotStarted };
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                stage(),
                stage(),
                recreate.then(|| U256::from(974u64)),
                recreate.then(|| "sb-old".into()),
            );
            t.deployments.by_seal.lock().unwrap().get_mut(&seal).unwrap().owner = Address::ZERO;
            t.sandbox.create_fails.store(true, Ordering::SeqCst);
            *t.sandbox.fail_status.lock().unwrap() = Some(503);
            *t.sandbox.fail_msg.lock().unwrap() = Some(refusal.into());

            if recreate {
                handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create")).await.unwrap();
            } else {
                handle_deploy(
                    &t.ctx,
                    seal,
                    Address::ZERO,
                    default_test_i_data(),
                    "Sage".to_string(),
                    "DeFi helper".to_string(),
                    None,
                    Some(dummy_envelope("create")),
                    false,
                )
                .await
                .unwrap();
            }

            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert_eq!(d.phase, DeploymentPhase::Offline, "recreate {recreate}: {told}");
            assert!(
                matches!(d.container_stage, StageStatus::Failed { ref reason, .. } if reason.contains(told)),
                "recreate {recreate}: {:?}",
                d.container_stage
            );
        }
    }

    #[tokio::test]
    async fn a_reset_refused_for_want_of_room_leaves_the_old_sandbox_to_start() {
        let no_room = r#"{"error":"this provider has no room for another sandbox right now"}"#;
        let full_disk = r#"{"error":"this provider's disk is nearly full and it is not taking new sandboxes; try again later or use another provider"}"#;
        for (status, refusal, told) in [
            (503, no_room, Some("reset refused: the sandbox provider has no room for another sandbox right now")),
            (503, full_disk, Some("reset refused: the sandbox provider's disk is nearly full")),
            (503, "upstream connect error", None),
            (502, no_room, None),
            (402, r#"{"error":"insufficient balance"}"#, None),
        ] {
            let case = format!("{status} {refusal}");
            let t = make_test_ctx();
            let seal = dummy_seal();
            let done = || StageStatus::Confirmed { at: Utc::now() };
            seed_deployment(&t.deployments, seal, Vec::new(), done(), done(), Some(U256::from(974u64)), Some("sb-old".into()));
            {
                let mut rows = t.deployments.by_seal.lock().unwrap();
                let row = rows.get_mut(&seal).unwrap();
                row.owner = Address::ZERO;
                row.container_stage = done();
            }
            seed_boot_authorization(&t, seal).await;
            set_provider_state(&t, Some("started"), None);
            t.sandbox.create_fails.store(true, Ordering::SeqCst);
            *t.sandbox.fail_status.lock().unwrap() = Some(status);
            *t.sandbox.fail_msg.lock().unwrap() = Some(refusal.into());

            let reset = run(
                &t.ctx,
                JobPayload::SandboxRecreate { seal_id: seal, sandbox_envelope: dummy_envelope("create") },
            )
            .await;

            assert_eq!(t.sandbox.app_stop_calls.load(Ordering::SeqCst), 1, "{case}: it ran and was stopped");
            set_provider_state(&t, Some("stopped"), None);
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"), "{case}");
            let started = run_start(&t, seal).await;
            let Some(told) = told else {
                assert!(matches!(d.container_stage, StageStatus::Failed { .. }), "{case}: {:?}", d.container_stage);
                started.unwrap_err();
                assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0, "{case}: something may have been made");
                continue;
            };
            reset.unwrap_err();
            assert!(
                matches!(&d.container_stage, StageStatus::Stopped { reason, .. } if reason.starts_with(told)),
                "{case}: {:?}",
                d.container_stage
            );
            assert!(d.last_provision_error.is_some_and(|it| it.starts_with(told)), "{case}");
            started.unwrap();
            assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 1, "{case}: the old sandbox starts again");
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(matches!(d.container_stage, StageStatus::Submitted { .. }), "{case}: {:?}", d.container_stage);
        }
    }

    #[tokio::test]
    async fn deploy_bails_and_leaves_no_sandbox_when_mint_fails() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        t.chain.register_fails.store(true, Ordering::SeqCst); // mint fails

        let res = handle_deploy(
            &t.ctx,
            seal,
            Address::from([0x66; 20]),
            default_test_i_data(),
            "Sage".to_string(),
            "DeFi helper".to_string(),
            None,
            Some(dummy_envelope("create")),
            false,
        )
        .await;

        assert!(res.is_err(), "identity failure must fail the deploy");
        assert_eq!(
            t.sandbox.create_calls.load(Ordering::SeqCst),
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            "every sandbox it created is deleted"
        );
        assert_eq!(
            t.chain.set_uri_calls.load(Ordering::SeqCst),
            0,
            "setAgentURI must NOT run when identity failed"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.phase, DeploymentPhase::Failed, "mint failure = Failed");
        assert_eq!(d.sandbox_id, None);
    }

    #[tokio::test]
    async fn the_reaper_still_refuses_a_bound_sandbox_whose_identity_is_fine() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(106u64)),
            Some("sb-live".into()),
        );
        t.deployments
            .enqueue_operator_teardown(seal, "sb-live")
            .await
            .unwrap();
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 0);
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
    }

    /// Store a credential set for `seal` at its current epoch, as
    /// `POST /credentials` does.
    async fn store_set(ctx: &Ctx, seal: SealId) {
        let epoch = ctx.credentials.epoch(seal).await.unwrap();
        ctx.credentials
            .put(
                seal,
                Address::from([0x66; 20]),
                epoch,
                0,
                serde_json::json!({"set": {}}),
                serde_json::json!({}),
            )
            .await
            .unwrap();
    }

    const SECOND: std::time::Duration = std::time::Duration::from_secs(1);
    const GRACE: std::time::Duration = std::time::Duration::from_secs(10);
    const CAP: std::time::Duration = std::time::Duration::from_secs(60);

    /// A mint track that ends as `end` after `after`, as handle_deploy's.
    fn mint_ending(
        after: Option<(std::time::Duration, MintTrack)>,
    ) -> tokio::sync::watch::Receiver<MintTrack> {
        let (track, seen) = tokio::sync::watch::channel(MintTrack::Running);
        tokio::spawn(async move {
            match after {
                Some((after, end)) => {
                    tokio::time::sleep(after).await;
                    track.send_replace(end);
                    // Kept until the wait is over, as the deploy's track is.
                    tokio::time::sleep(CAP * 2).await;
                }
                None => tokio::time::sleep(CAP * 2).await,
            }
        });
        seen
    }

    /// A deploy's container waits for the owner's credential set: at once
    /// when it is stored, until it is stored, and never past the cap; a set
    /// from an earlier ownership does not count.
    #[tokio::test(start_paused = true)]
    async fn the_container_waits_for_the_credential_set() {
        let t = make_test_ctx();

        let none = dummy_seal();
        let at = tokio::time::Instant::now();
        assert_eq!(
            wait_for_credentials(&t.ctx, none, mint_ending(None), GRACE, CAP).await,
            CredentialWait::Cap,
            "no set and a mint still running: gives up"
        );
        assert!(at.elapsed() >= CAP, "and only at the cap");

        let stored = B256::repeat_byte(0x21);
        seed_deployment(
            &t.deployments,
            stored,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        store_set(&t.ctx, stored).await;
        let at = tokio::time::Instant::now();
        assert_eq!(
            wait_for_credentials(&t.ctx, stored, mint_ending(None), GRACE, CAP).await,
            CredentialWait::Stored,
            "a set stored before the mint ends"
        );
        assert!(at.elapsed() < SECOND, "is taken at once");

        let earlier = B256::repeat_byte(0x22);
        seed_deployment(
            &t.deployments,
            earlier,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        store_set(&t.ctx, earlier).await;
        t.ctx.credentials.set_epoch(earlier, 7).await.unwrap();
        assert_eq!(
            wait_for_credentials(&t.ctx, earlier, mint_ending(None), GRACE, CAP).await,
            CredentialWait::Cap,
            "an earlier ownership's set is not"
        );

        let later = B256::repeat_byte(0x23);
        seed_deployment(
            &t.deployments,
            later,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        let ctx = t.ctx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(3 * SECOND).await;
            store_set(&ctx, later).await;
        });
        let at = tokio::time::Instant::now();
        assert_eq!(
            wait_for_credentials(&t.ctx, later, mint_ending(None), GRACE, CAP).await,
            CredentialWait::Stored,
            "a set stored while waiting"
        );
        assert!(at.elapsed() < 5 * SECOND, "is taken when it is stored");
    }

    /// The wait ends with the mint: `grace` after a mint that is done, at
    /// once after one that failed; a set stored in the grace still counts.
    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_credential_set_ends_with_the_mint() {
        let t = make_test_ctx();

        let done = B256::repeat_byte(0x31);
        let at = tokio::time::Instant::now();
        assert_eq!(
            wait_for_credentials(
                &t.ctx,
                done,
                mint_ending(Some((3 * SECOND, MintTrack::Done))),
                GRACE,
                CAP
            )
            .await,
            CredentialWait::AfterMint,
            "no set after a mint that is done"
        );
        let waited = at.elapsed();
        assert!(
            waited >= 3 * SECOND + GRACE && waited < 5 * SECOND + GRACE,
            "ends the grace after the mint, not at the cap ({waited:?})"
        );

        let failed = B256::repeat_byte(0x32);
        let at = tokio::time::Instant::now();
        assert_eq!(
            wait_for_credentials(
                &t.ctx,
                failed,
                mint_ending(Some((2 * SECOND, MintTrack::Failed))),
                GRACE,
                CAP
            )
            .await,
            CredentialWait::MintFailed,
            "a failed mint"
        );
        assert!(at.elapsed() < 3 * SECOND, "ends the wait at once");

        let in_grace = B256::repeat_byte(0x33);
        seed_deployment(
            &t.deployments,
            in_grace,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        let ctx = t.ctx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(6 * SECOND).await;
            store_set(&ctx, in_grace).await;
        });
        assert_eq!(
            wait_for_credentials(
                &t.ctx,
                in_grace,
                mint_ending(Some((2 * SECOND, MintTrack::Done))),
                GRACE,
                CAP
            )
            .await,
            CredentialWait::Stored,
            "a set stored in the grace"
        );

        let late_mint = B256::repeat_byte(0x34);
        let at = tokio::time::Instant::now();
        assert_eq!(
            wait_for_credentials(
                &t.ctx,
                late_mint,
                mint_ending(Some((55 * SECOND, MintTrack::Done))),
                GRACE,
                CAP
            )
            .await,
            CredentialWait::Cap,
            "a mint done late"
        );
        assert!(at.elapsed() < CAP + SECOND, "still ends at the cap");
    }

    /// With `await_credentials`, a deploy whose mint fails creates no
    /// container at all.
    #[tokio::test]
    async fn deploy_waiting_for_credentials_skips_the_container_when_the_mint_fails() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        t.chain.register_fails.store(true, Ordering::SeqCst);
        let res = handle_deploy(
            &t.ctx,
            seal,
            Address::from([0x66; 20]),
            default_test_i_data(),
            "Sage".to_string(),
            "DeFi helper".to_string(),
            None,
            Some(dummy_envelope("create")),
            true,
        )
        .await;
        assert!(res.is_err(), "the deploy fails with its mint");
        assert_eq!(
            t.sandbox.create_calls.load(Ordering::SeqCst),
            0,
            "no container is created"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::NotStarted),
            "{:?}",
            d.container_stage
        );
        assert_eq!(d.phase, DeploymentPhase::Failed);
    }

    /// With `await_credentials` and the set stored, the deploy creates its
    /// container as before.
    #[tokio::test]
    async fn deploy_waiting_for_credentials_creates_the_container() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        store_set(&t.ctx, seal).await;
        handle_deploy(
            &t.ctx,
            seal,
            Address::from([0x66; 20]),
            default_test_i_data(),
            "Sage".to_string(),
            "DeFi helper".to_string(),
            None,
            Some(dummy_envelope("create")),
            true,
        )
        .await
        .expect("deploy");
        assert_eq!(
            t.sandbox.create_calls.load(Ordering::SeqCst),
            1,
            "the container is created"
        );
    }

    /// ATTESTOR_PQ_DATA_KEYS_ENABLED: a mint seals its data keys hybrid, and the
    /// agent's own keys open them and the data.
    #[tokio::test]
    async fn deploy_seals_data_keys_hybrid_when_on() {
        for on in [false, true] {
            let mut t = make_test_ctx();
            t.ctx.cfg.pq_data_keys_enabled = on;
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::NotStarted,
                StageStatus::NotStarted,
                None,
                None,
            );
            handle_deploy(
                &t.ctx,
                seal,
                Address::from([0x66; 20]),
                default_test_i_data(),
                "Sage".to_string(),
                "DeFi helper".to_string(),
                None,
                None,
                false,
            )
            .await
            .expect("deploy");
            let (_, _, keys) = t.chain.last_register.lock().unwrap().clone().unwrap();
            assert!(!keys.is_empty());
            let kp = t.ctx.crypto.derive_agent_seal(seal).await.unwrap();
            let kem = hybrid_kem::agent_kem_key(&t.ctx.crypto.derive_pq_root(seal).await.unwrap());
            for key in keys {
                assert_eq!(hybrid_kem::is_hybrid(&key), on);
                if on {
                    let data_key = hybrid_kem::open(
                        &kp.priv_key,
                        &kem,
                        hybrid_kem::CONTEXT_DATA_KEY,
                        &key,
                    )
                    .unwrap();
                    assert_eq!(data_key.len(), 32);
                }
            }
        }
    }

    // ── handle_clone ──────────────────────────────────────────────────

    /// Seed a fresh (all-NotStarted, no-iData) deployment row with a custom
    /// seal/agentSeal/owner — as the /clone route would insert for a clone.
    fn seed_fresh_row(
        repo: &InMemoryDeploymentRepo,
        seal: SealId,
        agent_seal_addr: Address,
        owner: Address,
    ) {
        let now = Utc::now();
        repo.seed(Deployment {
            seal_id: seal,
            agent_seal_addr,
            owner,
            agent_id: None,
            agent_uri: String::new(),
            agent_card: serde_json::Value::Object(Default::default()),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: derive_phase(
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
                &StageStatus::NotStarted,
            ),
            storage_stage: StageStatus::NotStarted,
            mint_stage: StageStatus::NotStarted,
            container_stage: StageStatus::NotStarted,
            sandbox_id: None,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        });
    }

    #[tokio::test]
    async fn handle_clone_reseals_and_mints_to_target() {
        let t = make_test_ctx();
        let source_seal = B256::repeat_byte(0x11);
        let new_seal = B256::repeat_byte(0x22);
        let target = Address::from([0xbb; 20]);

        let source_kp = t.ctx.crypto.derive_agent_seal(source_seal).await.unwrap();
        let new_kp = t.ctx.crypto.derive_agent_seal(new_seal).await.unwrap();
        // Source's AUTHORITATIVE on-chain iData: a known dataKey sealed to the
        // SOURCE agentSeal. Clone reads this from the chain (not the DB).
        let known_key = vec![0x9u8; 32];
        let sealed = t
            .ctx
            .crypto
            .ecies_encrypt(&known_key, &source_kp.pub_key)
            .unwrap();
        t.chain.seed_idata(
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![Bytes::from(sealed)],
        );
        // Source deployment only needs to exist + be minted (agent_id set);
        // its DB i_data is intentionally NOT used by clone anymore.
        seed_deployment(
            &t.deployments,
            source_seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(5u64)),
            None,
        );
        seed_fresh_row(&t.deployments, new_seal, new_kp.address, target);

        handle_clone(
            &t.ctx,
            new_seal,
            source_seal,
            target,
            "Sage".into(),
            "d".into(),
            None,
            JobCloneAuth::Owner,
        )
        .await
        .expect("clone must succeed");

        // Minted to the target owner with the clone's new agentSeal, and the
        // minted sealed_key re-seals correctly: decrypting it with the NEW
        // agentSeal priv yields the SAME source dataKey (data reused).
        let (to, agent_seal, keys) = t.chain.last_register.lock().unwrap().clone().unwrap();
        assert_eq!(to, target, "must mint to target_owner");
        assert_eq!(
            agent_seal, new_kp.address,
            "must mint with the clone's agentSeal"
        );
        assert_eq!(keys.len(), 1);
        let got = t
            .ctx
            .crypto
            .ecies_decrypt(&keys[0], &new_kp.priv_key)
            .unwrap();
        assert_eq!(
            got, known_key,
            "re-sealed key must yield the source dataKey under the clone agentSeal"
        );
        // Storage reuse: NO upload happened (source roots reused via chain iData).
        assert_eq!(
            t.storage.upload_calls.load(Ordering::SeqCst),
            0,
            "clone must reuse source storage, not re-upload"
        );
        // Identity finalized → Offline; setAgentURI ran once.
        let clone = t.deployments.get(new_seal).await.unwrap().unwrap();
        assert_eq!(clone.phase, DeploymentPhase::Offline, "clone lands Offline");
        assert!(clone.agent_id.is_some(), "clone must be minted");
        assert_eq!(t.chain.set_uri_calls.load(Ordering::SeqCst), 1);
        assert_eq!(uses_of_its_source(&t, new_seal), [one_entry(0x33)]);
    }

    fn one_entry(byte: u8) -> B256 {
        alloy::primitives::keccak256(B256::repeat_byte(byte))
    }

    fn uses_of_its_source(t: &TestCtx, clone: SealId) -> Vec<B256> {
        let noted = t.deployments.source_versions.lock().unwrap();
        noted.get(&clone).into_iter().flatten().copied().collect()
    }

    #[tokio::test]
    async fn handle_clone_contract_mode_mints_via_clone_from() {
        // Issue #133: a contract-mode clone must mint through the policy-
        // gated `cloneFrom` (NOT registerWithSeal), carrying the live
        // authorizer, the buyer's auth_data and the re-sealed keys.
        let t = make_test_ctx();
        let source_seal = B256::repeat_byte(0x11);
        let new_seal = B256::repeat_byte(0x22);
        let buyer = Address::from([0xbb; 20]);
        let authorizer = Address::from([0xa7; 20]);
        let auth_data = Bytes::from_static(b"purchase-1");

        let source_kp = t.ctx.crypto.derive_agent_seal(source_seal).await.unwrap();
        let new_kp = t.ctx.crypto.derive_agent_seal(new_seal).await.unwrap();
        let known_key = vec![0x9u8; 32];
        let sealed = t
            .ctx
            .crypto
            .ecies_encrypt(&known_key, &source_kp.pub_key)
            .unwrap();
        t.chain.seed_idata(
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![Bytes::from(sealed)],
        );
        seed_deployment(
            &t.deployments,
            source_seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(5u64)),
            None,
        );
        seed_fresh_row(&t.deployments, new_seal, new_kp.address, buyer);

        handle_clone(
            &t.ctx,
            new_seal,
            source_seal,
            buyer,
            "Sage".into(),
            "d".into(),
            None,
            JobCloneAuth::Contract {
                authorizer,
                auth_data: auth_data.clone(),
                caller: buyer,
            },
        )
        .await
        .expect("contract-mode clone must succeed");

        // Minted via cloneFrom with the full policy context…
        let p = t.chain.last_clone_from.lock().unwrap().clone().unwrap();
        assert_eq!(p.to, buyer, "cloneFrom mints to the buyer");
        assert_eq!(p.agent_seal, new_kp.address);
        assert_eq!(p.seal_id, new_seal);
        assert_eq!(p.caller, buyer, "caller = the buyer (route-proven)");
        assert_eq!(p.authorizer, authorizer, "live authorizer forwarded");
        assert_eq!(p.auth_data, auth_data, "buyer auth_data forwarded");
        assert_eq!(
            p.data_hashes,
            vec![B256::repeat_byte(0x33)],
            "live dataHashes submitted"
        );
        // …and NOT via registerWithSeal.
        assert!(
            t.chain.last_register.lock().unwrap().is_none(),
            "contract mode must not touch registerWithSeal"
        );
        // The re-sealed key decrypts under the clone's agentSeal.
        let got = t
            .ctx
            .crypto
            .ecies_decrypt(&p.sealed_keys[0], &new_kp.priv_key)
            .unwrap();
        assert_eq!(
            got, known_key,
            "re-sealed key must yield the source dataKey"
        );
        // Identity finalized as usual.
        let clone = t.deployments.get(new_seal).await.unwrap().unwrap();
        assert_eq!(clone.phase, DeploymentPhase::Offline, "clone lands Offline");
        assert!(clone.agent_id.is_some(), "clone must be minted");
    }

    /// Owner-mode clone of a minted source (agent 5) by `signer` to
    /// `target`, against a gate whose `VERSION()` is `gate_version`.
    async fn run_owner_signed_clone(gate_version: Option<&str>) -> (TestCtx, Address, Address) {
        run_owner_signed_clone_moving(gate_version, false).await
    }

    /// `source_moves`: the source commits under the first cloneFrom mint
    /// (its dataHash becomes 0x44), so that mint fails as the gate's check
    /// (`mined`: it is mined and reverts, rather than failing to submit).
    async fn run_owner_signed_clone_moving(
        gate_version: Option<&str>,
        source_moves: bool,
    ) -> (TestCtx, Address, Address) {
        run_owner_signed_clone_moving_mined(gate_version, source_moves, false).await
    }

    async fn run_owner_signed_clone_moving_mined(
        gate_version: Option<&str>,
        source_moves: bool,
        mined: bool,
    ) -> (TestCtx, Address, Address) {
        let t = make_test_ctx();
        t.chain
            .clone_from_moved_mines
            .store(mined, Ordering::SeqCst);
        run_owner_signed_clone_with(t, gate_version, source_moves).await
    }

    async fn run_owner_signed_clone_with(
        t: TestCtx,
        gate_version: Option<&str>,
        source_moves: bool,
    ) -> (TestCtx, Address, Address) {
        *t.chain.clone_gate.version.lock().unwrap() = gate_version.map(str::to_string);
        let source_seal = B256::repeat_byte(0x11);
        let new_seal = B256::repeat_byte(0x22);
        let signer = Address::from([0x5a; 20]);
        let target = Address::from([0xbb; 20]);
        let source_kp = t.ctx.crypto.derive_agent_seal(source_seal).await.unwrap();
        let new_kp = t.ctx.crypto.derive_agent_seal(new_seal).await.unwrap();
        let sealed = t
            .ctx
            .crypto
            .ecies_encrypt(&[0x9u8; 32], &source_kp.pub_key)
            .unwrap();
        t.chain.seed_idata(
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![Bytes::from(sealed)],
        );
        seed_deployment(
            &t.deployments,
            source_seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(5u64)),
            None,
        );
        seed_fresh_row(&t.deployments, new_seal, new_kp.address, target);
        if source_moves {
            let sealed = t
                .ctx
                .crypto
                .ecies_encrypt(&[0x8u8; 32], &source_kp.pub_key)
                .unwrap();
            *t.chain.clone_from_source_moves.lock().unwrap() = Some((
                vec![IntelligentData {
                    description: "{}".into(),
                    data_hash: B256::repeat_byte(0x44),
                }],
                vec![Bytes::from(sealed)],
            ));
        }
        handle_clone(
            &t.ctx,
            new_seal,
            source_seal,
            target,
            "Sage".into(),
            "d".into(),
            None,
            JobCloneAuth::OwnerSigned { signer },
        )
        .await
        .expect("owner clone must succeed");
        (t, signer, target)
    }

    #[tokio::test]
    async fn a_clone_from_mint_the_source_moved_under_is_made_again() {
        // The source commits between the last read and the mint: the gate's
        // dataHash check fails it (at submission, or mined and reverted), and
        // the worker reads, re-seals and mints again instead of failing.
        for mined in [false, true] {
            let (t, _, target) =
                run_owner_signed_clone_moving_mined(Some("1.2.0"), true, mined).await;
            assert_eq!(
                t.chain.clone_from_calls.load(Ordering::SeqCst),
                2,
                "mined={mined}"
            );
            let p = t.chain.last_clone_from.lock().unwrap().clone().unwrap();
            assert_eq!(p.to, target);
            assert_eq!(
                p.data_hashes,
                vec![B256::repeat_byte(0x44)],
                "mined={mined}"
            );
        }
        // Minted after all though the submission failed: recorded, not
        // minted again.
        {
            let t = make_test_ctx();
            t.chain
                .clone_from_moved_minted
                .store(true, Ordering::SeqCst);
            let (t2, _, _) = run_owner_signed_clone_with(t, Some("1.2.0"), true).await;
            assert_eq!(t2.chain.clone_from_calls.load(Ordering::SeqCst), 1);
            let d = t2
                .deployments
                .get(B256::repeat_byte(0x22))
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(d.mint_stage, StageStatus::Confirmed { .. }),
                "{:?}",
                d.mint_stage
            );
            assert!(d.agent_id.is_some());
        }
        let (t, _, target) = run_owner_signed_clone_moving(Some("1.2.0"), true).await;
        assert_eq!(t.chain.clone_from_calls.load(Ordering::SeqCst), 2);
        let p = t.chain.last_clone_from.lock().unwrap().clone().unwrap();
        assert_eq!(p.to, target);
        assert_eq!(
            p.data_hashes,
            vec![B256::repeat_byte(0x44)],
            "the live version"
        );
        let mut either = [one_entry(0x33), one_entry(0x44)];
        either.sort();
        assert_eq!(uses_of_its_source(&t, B256::repeat_byte(0x22)), either);
        let new_kp = t
            .ctx
            .crypto
            .derive_agent_seal(B256::repeat_byte(0x22))
            .await
            .unwrap();
        assert_eq!(
            t.ctx
                .crypto
                .ecies_decrypt(&p.sealed_keys[0], &new_kp.priv_key)
                .unwrap(),
            vec![0x8u8; 32],
            "the live key, re-sealed to the clone"
        );
        let d = t
            .deployments
            .get(B256::repeat_byte(0x22))
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(d.mint_stage, StageStatus::Confirmed { .. }),
            "{:?}",
            d.mint_stage
        );
    }

    #[tokio::test]
    async fn a_clone_from_mint_reads_the_source_again_when_it_moved() {
        let t = make_test_ctx();
        let source_seal = B256::repeat_byte(0x11);
        let new_seal = B256::repeat_byte(0x22);
        let source_kp = t.ctx.crypto.derive_agent_seal(source_seal).await.unwrap();
        let new_kp = t.ctx.crypto.derive_agent_seal(new_seal).await.unwrap();
        let sealed = t
            .ctx
            .crypto
            .ecies_encrypt(&[0x9u8; 32], &source_kp.pub_key)
            .unwrap();
        seed_fresh_row(&t.deployments, new_seal, new_kp.address, Address::ZERO);
        // On chain now: the version the source committed after the read.
        t.chain.seed_idata(
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(0x44),
            }],
            vec![Bytes::from(sealed.clone())],
        );
        let read_before = (
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![Bytes::from(sealed)],
        );
        let (idatas, keys) = fresh_for_clone_from(
            &t.ctx,
            new_seal,
            U256::from(5u64),
            source_seal,
            &new_kp,
            read_before,
        )
        .await
        .unwrap();
        assert_eq!(
            idatas[0].data_hash,
            B256::repeat_byte(0x44),
            "the live version"
        );
        assert_eq!(
            t.ctx
                .crypto
                .ecies_decrypt(&keys[0], &new_kp.priv_key)
                .unwrap(),
            vec![0x9u8; 32],
            "re-sealed to the clone"
        );
    }

    #[tokio::test]
    async fn handle_clone_owner_signed_mints_through_a_1_2_gate() {
        // CloneGate 1.2.0: the source's current owner clones through
        // cloneFrom (caller = the verified signer, no policy) and the clone
        // gets lineage.
        let (t, signer, target) = run_owner_signed_clone(Some("1.2.0")).await;
        let p = t.chain.last_clone_from.lock().unwrap().clone().unwrap();
        assert_eq!(p.source_agent_id, U256::from(5u64));
        assert_eq!(p.to, target);
        assert_eq!(p.caller, signer, "caller = the source owner who signed");
        assert_eq!(p.authorizer, Address::ZERO);
        assert!(p.auth_data.is_empty());
        assert!(t.chain.last_register.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn handle_clone_owner_signed_uses_register_before_1_2_or_without_a_gate() {
        for version in [Some("1.1.0"), None] {
            let (t, _, target) = run_owner_signed_clone(version).await;
            assert!(
                t.chain.last_clone_from.lock().unwrap().is_none(),
                "{version:?}"
            );
            let (to, _, _) = t.chain.last_register.lock().unwrap().clone().unwrap();
            assert_eq!(to, target, "{version:?}");
        }
    }

    #[tokio::test]
    async fn handle_clone_reseal_failure_marks_mint_failed() {
        let t = make_test_ctx();
        let source_seal = B256::repeat_byte(0x11);
        let new_seal = B256::repeat_byte(0x22);
        let target = Address::from([0xbb; 20]);
        let new_kp = t.ctx.crypto.derive_agent_seal(new_seal).await.unwrap();
        // Corrupt on-chain sealed_key → ecies_decrypt fails → pre-mint failure.
        t.chain.seed_idata(
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![Bytes::from(vec![0u8; 10])],
        );
        seed_deployment(
            &t.deployments,
            source_seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(5u64)),
            None,
        );
        seed_fresh_row(&t.deployments, new_seal, new_kp.address, target);

        let res = handle_clone(
            &t.ctx,
            new_seal,
            source_seal,
            target,
            "Sage".into(),
            "d".into(),
            None,
            JobCloneAuth::Owner,
        )
        .await;
        assert!(res.is_err(), "re-seal failure must bail");
        let clone = t.deployments.get(new_seal).await.unwrap().unwrap();
        assert!(
            matches!(clone.mint_stage, StageStatus::Failed { .. }),
            "pre-mint failure must flip mint_stage=Failed, got {:?}",
            clone.mint_stage
        );
        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            0,
            "mint must not run when re-seal failed"
        );
    }

    // ── clone retry (issue #147): resume re-drives handle_clone ─────────────

    #[tokio::test]
    async fn resume_clone_row_reruns_handle_clone_from_recipe() {
        let t = make_test_ctx();
        let source_seal = B256::repeat_byte(0x11);
        let new_seal = B256::repeat_byte(0x22);
        let target = Address::from([0xbb; 20]);

        let source_kp = t.ctx.crypto.derive_agent_seal(source_seal).await.unwrap();
        let new_kp = t.ctx.crypto.derive_agent_seal(new_seal).await.unwrap();
        let known_key = vec![0x9u8; 32];
        let sealed = t
            .ctx
            .crypto
            .ecies_encrypt(&known_key, &source_kp.pub_key)
            .unwrap();
        t.chain.seed_idata(
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(0x33),
            }],
            vec![Bytes::from(sealed)],
        );
        seed_deployment(
            &t.deployments,
            source_seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(5u64)),
            None,
        );
        seed_failed_clone_row(
            &t.deployments,
            new_seal,
            new_kp.address,
            target,
            source_seal,
            JobCloneAuth::Owner,
        );

        // NOTE: empty artifacts — pre-#147 this path minted an empty iData
        // array (ERC7857EmptyData). The recipe dispatch must re-seal instead.
        handle_resume_deploy(&t.ctx, new_seal, Vec::new(), None)
            .await
            .expect("clone resume must succeed");

        let (to, agent_seal, keys) = t.chain.last_register.lock().unwrap().clone().unwrap();
        assert_eq!(to, target, "re-run must mint to the recipe's target");
        assert_eq!(
            agent_seal, new_kp.address,
            "re-run must keep the SAME sealId identity"
        );
        let got = t
            .ctx
            .crypto
            .ecies_decrypt(&keys[0], &new_kp.priv_key)
            .unwrap();
        assert_eq!(
            got, known_key,
            "materials must be freshly re-sealed, not read from the row"
        );
        let d = t.deployments.get(new_seal).await.unwrap().unwrap();
        assert!(d.agent_id.is_some(), "clone minted on retry");
        assert_eq!(
            d.phase,
            DeploymentPhase::Offline,
            "clone lands Offline after retry"
        );
    }

    #[tokio::test]
    async fn resume_clone_row_records_receipt_loss_without_reminting() {
        let t = make_test_ctx();
        let source_seal = B256::repeat_byte(0x11);
        let new_seal = B256::repeat_byte(0x22);
        let target = Address::from([0xbb; 20]);
        let new_kp = t.ctx.crypto.derive_agent_seal(new_seal).await.unwrap();
        seed_failed_clone_row(
            &t.deployments,
            new_seal,
            new_kp.address,
            target,
            source_seal,
            JobCloneAuth::Owner,
        );
        // Chain says the original clone mint actually landed.
        t.chain.seed_minted(new_seal, U256::from(77u64));

        handle_resume_deploy(&t.ctx, new_seal, Vec::new(), None)
            .await
            .expect("receipt-loss resume must succeed");

        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            0,
            "must NOT re-mint a clone the chain already shows minted"
        );
        let d = t.deployments.get(new_seal).await.unwrap().unwrap();
        assert_eq!(d.agent_id, Some(U256::from(77u64)));
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
    }

    #[tokio::test]
    async fn resume_legacy_empty_row_fails_with_clear_reason_not_empty_mint() {
        // A pre-#147 clone row: no recipe, no artifacts. The deploy-shaped
        // mint retry must fail HERE with a named cause instead of submitting
        // an empty mint that reverts ERC7857EmptyData on chain.
        let t = make_test_ctx();
        let seal = B256::repeat_byte(0x44);
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(), // nothing persisted
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Failed {
                at: Utc::now(),
                reason: "boom".into(),
            },
            None,
            None,
        );

        let err = handle_resume_deploy(&t.ctx, seal, Vec::new(), None)
            .await
            .expect_err("empty-artifact resume must fail");
        assert!(
            err.to_string().contains("nothing is left to mint it from"),
            "must name the real cause, got: {err}"
        );
        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            0,
            "must not submit a guaranteed-revert mint"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(&d.mint_stage, StageStatus::Failed { reason, .. } if reason.contains("nothing is left to mint it from"))
        );
    }

    // ── handle_resume_deploy ──────────────────────────────────────────

    /// Mark phase 2 as already complete on the seeded deployment. Some
    /// tests focus on mint/storage logic and don't want to hit the
    /// phase-2 bail in `handle_resume_deploy`. (The bail itself is
    /// covered by `resume_deploy_bails_when_phase2_pending_after_phase1`
    /// and the stub-card regression test.)
    fn mark_phase2_done(repo: &InMemoryDeploymentRepo, seal: SealId) {
        let mut g = repo.by_seal.lock().unwrap();
        let d = g.get_mut(&seal).unwrap();
        d.agent_uri = "http://oss.example/card.json".into();
        d.agent_card = serde_json::json!({"name": "Sage"});
    }

    async fn seed_receipt_failed_mint() -> (TestCtx, Arc<ReceiptErrorOnceChain>, B256, AgentId) {
        let mut t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::NotStarted,
            None,
            Some("sb-1".into()),
        );
        // Isolate mint recovery from the independently tested phase-2 path.
        mark_phase2_done(&t.deployments, seal);
        let chain = Arc::new(ReceiptErrorOnceChain {
            inner: t.chain.clone(),
            receipt_hashes: std::sync::Mutex::new(Vec::new()),
            receipt_unavailable: std::sync::atomic::AtomicBool::new(false),
            receipt_override: std::sync::Mutex::new(None),
            clone_calls: std::sync::atomic::AtomicU64::new(0),
        });
        t.ctx.chain = chain.clone();

        let err = run_mint_track(
            &t.ctx,
            seal,
            MintParams {
                to: Address::from([0x66; 20]),
                agent_uri: String::new(),
                metadata: Vec::new(),
                intelligent_datas: vec![IntelligentData {
                    description: "{}".into(),
                    data_hash: B256::repeat_byte(1),
                }],
                sealed_keys: vec![Bytes::from_static(b"sealed")],
                agent_seal: Address::from([0x55; 20]),
                seal_id: seal,
            },
        )
        .await
        .expect_err("first receipt read must fail after broadcast");
        assert!(err.to_string().contains("simulated receipt RPC timeout"));
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        let tx_hash = match d.mint_stage {
            StageStatus::Submitted {
                tx_hash: Some(hash),
                ..
            } => hash,
            other => panic!("receipt failure must preserve the submitted hash, got {other:?}"),
        };
        let minted_id = t
            .chain
            .get_agent_id_by_seal_id(seal)
            .await
            .unwrap()
            .expect("the original transaction already minted on chain");
        assert_eq!(*chain.receipt_hashes.lock().unwrap(), vec![tx_hash]);
        assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 1);
        (t, chain, tx_hash, minted_id)
    }

    async fn assert_resume_submitted_mint_after_receipt_error(indexer_recorded_id: bool) {
        let (t, chain, tx_hash, minted_id) = seed_receipt_failed_mint().await;
        let seal = dummy_seal();
        if indexer_recorded_id {
            // Mirrors on_agent_seal_set: the indexer fills agent_id but
            // does not transition mint_stage out of Submitted.
            t.deployments.set_agent_id(seal, minted_id).await.unwrap();
        }
        run(
            &t.ctx,
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: Vec::new(),
                sandbox_envelope: None,
            },
        )
        .await
        .expect("resume must reconcile an already submitted mint");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            1,
            "resume must never register again while the original hash is known"
        );
        assert!(
            chain
                .receipt_hashes
                .lock()
                .unwrap()
                .iter()
                .all(|hash| *hash == tx_hash),
            "any receipt retry must poll the original submitted transaction"
        );
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }),
            "resume must confirm the original mined transaction, got {:?} (agent_id={:?}, receipt_reads={})",
            d.mint_stage, d.agent_id, chain.receipt_hashes.lock().unwrap().len());
        assert_eq!(d.agent_id, Some(minted_id));
    }

    #[tokio::test]
    async fn resume_submitted_mint_after_receipt_error_reconciles_chain() {
        assert_resume_submitted_mint_after_receipt_error(false).await;
    }

    #[tokio::test]
    async fn resume_submitted_mint_after_receipt_error_with_indexed_id_confirms_stage() {
        assert_resume_submitted_mint_after_receipt_error(true).await;
    }

    #[tokio::test]
    async fn resume_submitted_mint_after_receipt_error_polls_original_hash() {
        let (t, chain, tx_hash, minted_id) = seed_receipt_failed_mint().await;
        let seal = dummy_seal();
        t.chain.seal_to_agent.lock().unwrap().clear();
        run(
            &t.ctx,
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: Vec::new(),
                sandbox_envelope: None,
            },
        )
        .await
        .expect("the original receipt must recover a missing live mapping");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *chain.receipt_hashes.lock().unwrap(),
            vec![tx_hash, tx_hash]
        );
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
        assert_eq!(d.agent_id, Some(minted_id));
    }

    async fn assert_resume_submitted_clone_after_receipt_error(
        phase2_done: bool,
        live_mapping: bool,
    ) {
        let mut t = make_test_ctx();
        let seal = dummy_seal();
        let source_seal = B256::repeat_byte(0x11);
        let owner = Address::from([0x66; 20]);
        let agent_seal = Address::from([0x55; 20]);
        let authorizer = Address::from([0xa7; 20]);
        // Keep the source recipe valid: the old dispatch would actually
        // re-seal and submit cloneFrom again instead of failing earlier.
        let source_kp = t.ctx.crypto.derive_agent_seal(source_seal).await.unwrap();
        seed_deployment(
            &t.deployments,
            source_seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(42)),
            None,
        );
        t.chain.seed_idata(
            vec![IntelligentData {
                description: "{}".into(),
                data_hash: B256::repeat_byte(1),
            }],
            vec![Bytes::from(
                t.ctx
                    .crypto
                    .ecies_encrypt(&[9; 32], &source_kp.pub_key)
                    .unwrap(),
            )],
        );
        seed_failed_clone_row(
            &t.deployments,
            seal,
            agent_seal,
            owner,
            source_seal,
            JobCloneAuth::Contract {
                authorizer,
                caller: owner,
                auth_data: Bytes::new(),
            },
        );
        if phase2_done {
            mark_phase2_done(&t.deployments, seal);
        } else {
            t.deployments
                .by_seal
                .lock()
                .unwrap()
                .get_mut(&seal)
                .unwrap()
                .clone_params
                .as_mut()
                .unwrap()
                .image = Some("https://example/clone.png".into());
        }
        let chain = Arc::new(ReceiptErrorOnceChain {
            inner: t.chain.clone(),
            receipt_hashes: std::sync::Mutex::new(Vec::new()),
            receipt_unavailable: std::sync::atomic::AtomicBool::new(false),
            receipt_override: std::sync::Mutex::new(None),
            clone_calls: std::sync::atomic::AtomicU64::new(0),
        });
        t.ctx.chain = chain.clone();
        run_clone_from_track(
            &t.ctx,
            seal,
            CloneFromParams {
                source_agent_id: U256::from(42),
                to: owner,
                data_hashes: vec![B256::repeat_byte(1)],
                sealed_keys: vec![Bytes::from_static(b"sealed")],
                agent_seal,
                seal_id: seal,
                caller: owner,
                authorizer,
                auth_data: Bytes::new(),
            },
            false,
        )
        .await
        .err()
        .expect("first clone receipt read must fail after successful submission");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        let tx_hash = match d.mint_stage {
            StageStatus::Submitted {
                tx_hash: Some(hash),
                ..
            } => hash,
            other => panic!("expected Submitted clone transaction, got {other:?}"),
        };
        if !live_mapping {
            t.chain.seal_to_agent.lock().unwrap().remove(&seal);
        }
        run(
            &t.ctx,
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: Vec::new(),
                sandbox_envelope: None,
            },
        )
        .await
        .expect("clone recovery must use its original receipt");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            chain.clone_calls.load(Ordering::SeqCst),
            1,
            "a known Submitted clone must not re-enter handle_clone"
        );
        assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *chain.receipt_hashes.lock().unwrap(),
            if live_mapping {
                vec![tx_hash]
            } else {
                vec![tx_hash, tx_hash]
            }
        );
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
        assert!(d.agent_id.is_some());
        assert!(
            !d.agent_uri.is_empty(),
            "a recovered clone must finalize its identity without requiring a sandbox"
        );
        assert_eq!(
            t.chain.set_uri_calls.load(Ordering::SeqCst),
            if phase2_done { 0 } else { 1 }
        );
        if !phase2_done {
            assert!(d.sandbox_id.is_none());
            assert_eq!(
                d.agent_card.get("name").and_then(|v| v.as_str()),
                Some("Sage")
            );
            assert_eq!(
                d.agent_card.get("description").and_then(|v| v.as_str()),
                Some("d")
            );
            assert_eq!(
                d.agent_card.get("image").and_then(|v| v.as_str()),
                Some("https://example/clone.png")
            );
            assert_eq!(d.phase, DeploymentPhase::Offline);
        }
    }

    #[tokio::test]
    async fn resume_submitted_clone_after_receipt_error_polls_original_hash_without_recloning() {
        assert_resume_submitted_clone_after_receipt_error(true, false).await;
    }

    #[tokio::test]
    async fn resume_submitted_clone_after_receipt_error_finalizes_identity_without_sandbox() {
        for live_mapping in [false, true] {
            assert_resume_submitted_clone_after_receipt_error(false, live_mapping).await;
        }
    }

    #[tokio::test]
    async fn resume_submitted_mint_after_receipt_error_pending_hash_never_resubmits() {
        let (t, chain, tx_hash, _) = seed_receipt_failed_mint().await;
        let seal = dummy_seal();
        // No live mapping yet, and the original hash is not readable.
        // This is uncertainty about a submitted tx, never permission to
        // mint again from the retry payload.
        t.chain.seal_to_agent.lock().unwrap().clear();
        chain.receipt_unavailable.store(true, Ordering::SeqCst);
        let result = run(
            &t.ctx,
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: vec![cleared_artifact(1)],
                sandbox_envelope: None,
            },
        )
        .await;
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            1,
            "an unknown submitted transaction must not cause another register"
        );
        assert!(
            matches!(d.mint_stage, StageStatus::Submitted { tx_hash: Some(hash), .. } if hash == tx_hash),
            "a receipt error must preserve the original Submitted hash"
        );
        assert_eq!(
            *chain.receipt_hashes.lock().unwrap(),
            vec![tx_hash, tx_hash],
            "resume must retry the existing hash when there is no live mint mapping"
        );
        assert!(
            result.is_err(),
            "receipt unavailability must not be reported as successful recovery"
        );
    }

    #[tokio::test]
    async fn resume_submitted_mint_without_hash_remains_submitted() {
        let (t, chain, tx_hash, _) = seed_receipt_failed_mint().await;
        let seal = dummy_seal();
        t.chain.seal_to_agent.lock().unwrap().clear();
        t.deployments
            .set_mint_stage(
                seal,
                StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now(),
                },
            )
            .await
            .unwrap();
        let err = run(
            &t.ctx,
            JobPayload::ResumeDeploy {
                seal_id: seal,
                artifacts: vec![cleared_artifact(1)],
                sandbox_envelope: None,
            },
        )
        .await
        .expect_err("an unknown hash must not be resubmitted");
        assert!(err.to_string().contains("still being looked up on chain"));
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(
            d.mint_stage,
            StageStatus::Submitted { tx_hash: None, .. }
        ));
        assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*chain.receipt_hashes.lock().unwrap(), vec![tx_hash]);
    }

    #[tokio::test]
    async fn resume_submitted_mint_conclusive_bad_receipts_fail_without_resubmission() {
        for (success, reason) in [(false, "mint tx reverted"), (true, "no Registered event")] {
            let (t, chain, tx_hash, _) = seed_receipt_failed_mint().await;
            let seal = dummy_seal();
            t.chain.seal_to_agent.lock().unwrap().clear();
            *chain.receipt_override.lock().unwrap() = Some(attestor_shared::ReceiptSummary {
                tx_hash,
                block_number: 7,
                success,
                agent_id: None,
            });
            let err = run(
                &t.ctx,
                JobPayload::ResumeDeploy {
                    seal_id: seal,
                    artifacts: Vec::new(),
                    sandbox_envelope: None,
                },
            )
            .await
            .expect_err("a conclusive invalid receipt must fail mint");
            assert!(err.to_string().contains(reason));
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.mint_stage, StageStatus::Failed { reason: ref r, .. } if r.contains(reason))
            );
            assert!(d.agent_id.is_none());
            assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                *chain.receipt_hashes.lock().unwrap(),
                vec![tx_hash, tx_hash]
            );
        }
    }

    #[tokio::test]
    async fn resume_deploy_short_circuits_when_mint_already_landed() {
        // Critical idempotency case: original mint tx actually confirmed
        // on chain but the receipt fetch lost the agent_id (RPC flake);
        // resume must NOT re-submit a duplicate mint. The chain-side
        // check comes first.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let seeded_agent_id = U256::from(42u64);
        // Seed: storage Confirmed, mint Failed, but chain says minted.
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Failed {
                at: Utc::now(),
                reason: "rpc".into(),
            },
            None,
            Some("sb-1".into()),
        );
        mark_phase2_done(&t.deployments, seal);
        t.chain.seed_minted(seal, seeded_agent_id);

        handle_resume_deploy(&t.ctx, seal, Vec::new(), None)
            .await
            .expect("resume must succeed");

        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            0,
            "must NOT re-submit mint when chain already shows it landed"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.agent_id, Some(seeded_agent_id));
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
        // Verify the MintConfirmed event was published with the right id.
        let events = t.events.events.lock().unwrap();
        let mint_confirmed = events
            .iter()
            .find(|e| matches!(e, WsEvent::MintConfirmed { .. }));
        assert!(mint_confirmed.is_some(), "MintConfirmed not emitted");
        if let Some(WsEvent::MintConfirmed { agent_id, .. }) = mint_confirmed {
            assert_eq!(*agent_id, seeded_agent_id);
        }
    }

    #[tokio::test]
    async fn resume_deploy_resubmits_mint_when_chain_says_no_agent() {
        // Inverse of above: chain has NO record → mint must be resubmitted.
        // Catches the regression where someone "optimizes" the short-
        // circuit to also skip the resubmit.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let agent_seal_addr = Address::from([0x55; 20]);
        // Need at least one artifact so MintParams is non-trivial. The job
        // carries these (post-`/retry`); the deployment snapshot is irrelevant.
        let arts = vec![IDataArtifact {
            ciphertext: Bytes::new(),
            ..artifact_with_ciphertext(0x01)
        }];
        seed_deployment(
            &t.deployments,
            seal,
            arts.clone(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Failed {
                at: Utc::now(),
                reason: "first attempt".into(),
            },
            None,
            Some("sb-1".into()),
        );
        mark_phase2_done(&t.deployments, seal);
        // chain.seal_to_agent intentionally NOT seeded.

        handle_resume_deploy(&t.ctx, seal, arts, None)
            .await
            .expect("resume must succeed");

        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            1,
            "expected exactly one mint resubmission"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
        assert!(
            d.agent_id.is_some(),
            "agent_id must be recorded after mint confirms"
        );
        let _ = agent_seal_addr;
    }

    #[tokio::test]
    async fn resume_deploy_only_runs_storage_when_only_storage_failed() {
        // If just storage is Failed and mint is fine, resume re-runs
        // storage track only — must NOT touch chain.register_with_seal.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let arts = vec![artifact_with_ciphertext(0x02)];
        seed_deployment(
            &t.deployments,
            seal,
            arts.clone(),
            StageStatus::Failed {
                at: Utc::now(),
                reason: "storage flake".into(),
            },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(99u64)),
            Some("sb-1".into()),
        );
        mark_phase2_done(&t.deployments, seal);

        handle_resume_deploy(&t.ctx, seal, arts, None)
            .await
            .expect("resume must succeed");

        assert_eq!(
            t.storage.upload_calls.load(Ordering::SeqCst),
            1,
            "expected exactly one storage upload"
        );
        assert_eq!(
            t.chain.register_calls.load(Ordering::SeqCst),
            0,
            "mint must NOT run when only storage failed"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    }

    #[tokio::test]
    async fn resume_uses_payload_artifacts_not_deployment_snapshot() {
        // Regression guard for the context-relocation change: the deployment
        // row's i_data is empty (it's only a transient pre-mint holder, blanked
        // after phase 2), yet resume must still re-run the storage track from
        // the artifacts carried by the job payload. If the handler regressed to
        // reading d.i_data, upload_calls would be 0.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(), // snapshot empty on purpose
            StageStatus::Failed {
                at: Utc::now(),
                reason: "storage flake".into(),
            },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(5u64)),
            Some("sb-1".into()),
        );
        mark_phase2_done(&t.deployments, seal);

        let arts = vec![artifact_with_ciphertext(0x0a)];
        handle_resume_deploy(&t.ctx, seal, arts, None)
            .await
            .expect("resume must succeed");

        assert_eq!(
            t.storage.upload_calls.load(Ordering::SeqCst),
            1,
            "storage must run from the payload artifacts even with d.i_data empty"
        );
    }

    #[tokio::test]
    async fn resume_deploy_runs_phase2_when_pending_after_phase1() {
        // After phase 1 fully Confirmed but phase 2 never ran
        // (agent_uri still empty), resume now reconstructs phase 2
        // from the stub agent_card. Used to bail in v0; flipped here.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let art = artifact_with_ciphertext(0x70);

        seed_deployment(
            &t.deployments,
            seal,
            vec![art],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(7u64)),
            Some("sb-1".into()),
        );
        write_stub_card(&t.deployments, seal, "Sage");

        handle_resume_deploy(&t.ctx, seal, Vec::new(), None)
            .await
            .expect("phase 2 reconstruction must succeed");

        // setAgentURI must have run exactly once.
        assert_eq!(
            t.chain.set_uri_calls.load(Ordering::SeqCst),
            1,
            "expected exactly one setAgentURI call"
        );
        // agent_uri populated, agent_card replaced with the canonical card.
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(!d.agent_uri.is_empty(), "agent_uri must be populated");
        assert_eq!(
            d.agent_card.get("name").and_then(|v| v.as_str()),
            Some("Sage"),
            "canonical card preserves name"
        );
        // AgentURIUpdated event fired.
        let events = t.events.events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, WsEvent::AgentURIUpdated { .. })),
            "AgentURIUpdated must be emitted"
        );
    }

    #[tokio::test]
    async fn resume_deploy_noop_when_nothing_failed() {
        // A retry against a deployment with no failed track and phase 2
        // already done must succeed silently — NOT redo storage, mint,
        // or set_agent_uri. Catches regressions where the "is-failed"
        // gate gets dropped.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let now = Utc::now();
        let mut d = Deployment {
            seal_id: seal,
            agent_seal_addr: Address::ZERO,
            owner: Address::ZERO,
            agent_id: Some(U256::from(1u64)),
            agent_uri: "http://oss.example/card.json".into(),
            agent_card: serde_json::json!({"name": "Sage"}),
            i_data: Vec::new(),
            framework: None,
            clone_params: None,
            phase: derive_phase(
                &StageStatus::Confirmed { at: now },
                &StageStatus::Confirmed { at: now },
                &StageStatus::Confirmed { at: now },
            ),
            storage_stage: StageStatus::Confirmed { at: now },
            mint_stage: StageStatus::Confirmed { at: now },
            container_stage: StageStatus::Confirmed { at: now },
            sandbox_id: Some("sb-1".into()),
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings: None,
            settings_last_good: None,
            settings_version: 0,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        };
        d.agent_card = serde_json::json!({"name": "Sage"});
        t.deployments.seed(d);

        handle_resume_deploy(&t.ctx, seal, Vec::new(), None)
            .await
            .expect("noop resume");

        assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 0);
        assert_eq!(t.storage.upload_calls.load(Ordering::SeqCst), 0);
        assert_eq!(t.chain.set_uri_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn resume_deploy_recovers_mint_then_phase2_in_one_call() {
        // End-to-end recovery: storage Confirmed, mint Failed, sandbox
        // up, agent_uri empty, only the stub agent_card cached. /retry
        // should: (a) short-circuit mint via on-chain check, (b) run
        // phase 2 to completion. Pre-flip this used to bail.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let art = artifact_with_ciphertext(0x71);

        seed_deployment(
            &t.deployments,
            seal,
            vec![art],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Failed {
                at: Utc::now(),
                reason: "first attempt".into(),
            },
            None,
            Some("sb-1".into()),
        );
        write_stub_card(&t.deployments, seal, "Sage");
        t.chain.seed_minted(seal, U256::from(7u64));

        handle_resume_deploy(&t.ctx, seal, Vec::new(), None)
            .await
            .expect("resume must succeed");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        // Mint recovered.
        assert_eq!(d.agent_id, Some(U256::from(7u64)));
        assert!(matches!(d.mint_stage, StageStatus::Confirmed { .. }));
        // Phase 2 completed — agent_uri populated, setAgentURI ran once.
        assert!(!d.agent_uri.is_empty(), "agent_uri populated by phase 2");
        assert_eq!(t.chain.set_uri_calls.load(Ordering::SeqCst), 1);
        // No mint resubmission (chain short-circuit).
        assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 0);
        // iData snapshot blanked at end of phase 2 (authoritative copy is
        // now on chain; a lingering snapshot would go stale).
        assert!(
            d.i_data.is_empty(),
            "phase 2 must blank the iData snapshot after agent ready"
        );
    }

    #[tokio::test]
    async fn resume_deploy_unknown_seal_id_errors() {
        let t = make_test_ctx();
        let err = handle_resume_deploy(&t.ctx, B256::repeat_byte(0xaa), Vec::new(), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("vanished"), "got: {err}");
    }

    // ── handle_sandbox_recreate ───────────────────────────────────────

    #[tokio::test]
    async fn sandbox_recreate_persists_new_id_emits_starting_and_deletes_orphan() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(11u64)),
            Some("sb-old".into()), // gets replaced
        );
        let new_id = "sb-fresh-deadbeef";
        let _ = std::mem::replace(
            &mut *t.sandbox.create_id.lock().unwrap(),
            new_id.to_string(),
        );
        *t.sandbox.create_container_pubkey.lock().unwrap() = Some(vec![0x02; 33]);

        let envelope = dummy_envelope("create");
        handle_sandbox_recreate(&t.ctx, seal, envelope)
            .await
            .expect("recreate must succeed");

        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some(new_id));
        // The first provision is bound to the key the provider certified for
        // this create.
        let auth = t
            .deployments
            .boot_authorization(seal)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(auth.sandbox_id.as_deref(), Some(new_id));
        assert_eq!(auth.container_pubkey, Some(vec![0x02; 33]));
        assert!(
            matches!(d.container_stage, StageStatus::Submitted { .. }),
            "container stage must be Submitted after recreate"
        );
        // ContainerStarting event published before sandbox.create.
        let events = t.events.events.lock().unwrap();
        let starting = events
            .iter()
            .any(|e| matches!(e, WsEvent::ContainerStarting { .. }));
        assert!(starting, "ContainerStarting not emitted");
        // Orphan cleanup fired exactly once, on the OLD sandbox id.
        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            1,
            "expected one admin_delete on the orphan"
        );
        assert_eq!(
            t.sandbox.last_admin_delete_id.lock().unwrap().as_deref(),
            Some("sb-old"),
            "admin_delete must target the OLD sandbox id, not the new one"
        );
    }

    #[tokio::test]
    async fn publish_row_state_publishes_the_rows_actual_state_for_every_stage() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(19u64)),
            None,
        );
        let now = Utc::now();
        let stages = [
            StageStatus::Submitted {
                tx_hash: None,
                at: now,
            },
            StageStatus::Confirmed { at: now },
            StageStatus::Stopped {
                at: now,
                reason: "user_stop".into(),
            },
            StageStatus::Failed {
                at: now,
                reason: "boom".into(),
            },
            StageStatus::NotStarted,
        ];
        for stage in stages {
            t.deployments
                .set_container_stage(seal, stage.clone())
                .await
                .unwrap();
            publish_row_state(&t.ctx, seal).await.unwrap();
            let events = t.events.events.lock().unwrap();
            let published = events
                .iter()
                .filter(|e| e.seal_id() == seal)
                .filter(|e| !matches!(e, WsEvent::StorageSubmitted { .. }))
                .last()
                .cloned();
            match (&stage, published) {
                (
                    StageStatus::Submitted { .. },
                    Some(WsEvent::ContainerStarting { .. }),
                ) => {}
                (StageStatus::Confirmed { .. }, Some(WsEvent::ContainerRunning { .. })) => {}
                (
                    StageStatus::Stopped { reason, .. },
                    Some(WsEvent::ContainerStopped { reason: got, .. }),
                ) if &got == reason => {}
                (
                    StageStatus::Failed { reason, .. },
                    Some(WsEvent::ContainerFailed { reason: got, .. }),
                ) if &got == reason => {}
                (StageStatus::NotStarted, Some(WsEvent::PhaseChanged { .. })) => {}
                (stage, event) => panic!("{stage:?} published {event:?}"),
            }
            drop(events);
            t.events.events.lock().unwrap().clear();
        }
    }

    #[tokio::test]
    async fn sandbox_recreate_stops_the_old_sandbox_before_creating() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(17u64)),
            Some("sb-old".into()),
        );
        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate succeeds");
        assert_eq!(
            t.sandbox.app_stop_calls.load(Ordering::SeqCst),
            1,
            "the reset stops the old sandbox before creating the new one"
        );
        let stop_targets: Vec<String> = t
            .sandbox
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "stop_as_app")
            .filter_map(|c| c.sandbox_id.clone())
            .collect();
        assert_eq!(stop_targets, vec!["sb-old".to_string()]);
    }

    #[tokio::test]
    async fn sandbox_recreate_skips_the_stop_when_the_old_sandbox_cannot_run() {
        let views = [
            (None, None, "missing"),
            (Some("stopped"), None, "down"),
            (Some("started"), Some("stopped"), "draining"),
            (Some("error"), None, "broken"),
        ];
        for (state, desired, label) in views {
            let t = make_test_ctx();
            *t.sandbox.sandbox_state.lock().unwrap() = state.map(str::to_string);
            *t.sandbox.sandbox_desired_state.lock().unwrap() = desired.map(str::to_string);
            t.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(21u64)),
                Some("sb-old".into()),
            );
            handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
                .await
                .unwrap_or_else(|e| panic!("{label}: recreate must proceed: {e}"));
            assert_eq!(
                t.sandbox.app_stop_calls.load(Ordering::SeqCst),
                0,
                "{label}: no stop call for a sandbox that cannot run"
            );
            assert_eq!(
                t.sandbox.create_calls.load(Ordering::SeqCst),
                1,
                "{label}: the new sandbox is created anyway"
            );
        }
    }

    #[tokio::test]
    async fn sandbox_recreate_clears_a_recorded_refusal() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(24u64)),
            Some("sb-old".into()),
        );
        t.deployments
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&seal)
            .unwrap()
            .last_provision_refusal = Some("provision refused: bad image".into());
        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate succeeds");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_refusal, None,
            "the reset's new boot attempt clears the refusal"
        );
    }

    #[tokio::test]
    async fn sandbox_recreate_still_stops_an_old_sandbox_that_may_run() {
        let stuck = (Some("creating"), None, "start_stuck");
        let pending = (Some("restoring"), Some("started"), "start_pending");
        for (state, desired, label) in [stuck, pending] {
            let t = make_test_ctx();
            *t.sandbox.sandbox_state.lock().unwrap() = state.map(str::to_string);
            *t.sandbox.sandbox_desired_state.lock().unwrap() = desired.map(str::to_string);
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(22u64)),
                Some("sb-old".into()),
            );
            handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
                .await
                .unwrap_or_else(|e| panic!("{label}: recreate must proceed: {e}"));
            assert_eq!(
                t.sandbox.app_stop_calls.load(Ordering::SeqCst),
                1,
                "{label}: the old sandbox that may still run is stopped"
            );
            assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
        }

        let t = make_test_ctx();
        t.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(23u64)),
            Some("sb-old".into()),
        );
        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .unwrap_or_else(|e| panic!("unknown: recreate must proceed: {e}"));
        assert_eq!(
            t.sandbox.app_stop_calls.load(Ordering::SeqCst),
            1,
            "an unreadable provider still gets its stop call"
        );
    }

    #[tokio::test]
    async fn sandbox_recreate_whose_stop_of_the_old_sandbox_fails_changes_nothing() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(18u64)),
            Some("sb-old".into()),
        );
        t.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        let err = handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("sb-old")
                || err.to_string().to_lowercase().contains("stop"),
            "{err}"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.sandbox_id.as_deref(),
            Some("sb-old"),
            "the failed reset keeps the row's sandbox id"
        );
        assert!(
            matches!(d.container_stage, StageStatus::NotStarted),
            "the failed reset keeps the row's stage: {:?}",
            d.container_stage
        );
        assert_eq!(
            t.sandbox.create_calls.load(Ordering::SeqCst),
            0,
            "no new sandbox may be created while the old one still runs"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("sb-old"));
        assert!(matches!(d.container_stage, StageStatus::NotStarted));
        assert!(d.provision_deadline.is_none());
    }

    #[tokio::test]
    async fn sandbox_recreate_admin_delete_failure_is_non_fatal() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(14u64)),
            Some("sb-old".into()),
        );
        t.sandbox.admin_delete_fails.store(true, Ordering::SeqCst);

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate succeeds despite admin_delete failure");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            1,
            "admin_delete should still have been attempted"
        );
    }

    #[tokio::test]
    async fn sandbox_recreate_create_failure_does_not_admin_delete() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(15u64)),
            Some("sb-old".into()),
        );
        t.sandbox.create_fails.store(true, Ordering::SeqCst);

        let _err = handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .unwrap_err();

        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            0,
            "admin_delete must NOT fire when sandbox.create failed"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.sandbox_id.as_deref(),
            Some("sb-old"),
            "sandbox_id must remain the old one when create failed"
        );
    }

    #[tokio::test]
    async fn sandbox_recreate_no_admin_delete_when_no_old_sandbox() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(16u64)),
            None,
        );

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate succeeds with no prior sandbox");

        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
    }

    #[tokio::test]
    async fn sandbox_recreate_no_admin_delete_when_old_id_equals_new_id() {
        // Defensive: if Daytona somehow returns the same id on
        // recreate, we must NOT admin_delete the just-spawned sandbox.
        let t = make_test_ctx();
        let seal = dummy_seal();
        // Match the ConfigurableSandbox default create_id.
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(17u64)),
            Some("mock-id".into()),
        );

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate succeeds");

        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            0,
            "admin_delete must NOT target the just-spawned sandbox"
        );
    }

    #[tokio::test]
    async fn sandbox_start_insufficient_balance_stays_stopped() {
        // 402 on Resume is owner-recoverable: the deployment must stay
        // Stopped (still resumable), the sandbox must NOT be reaped, and a
        // ContainerWarning (top-up hint) is emitted — NOT ContainerFailed.
        // Regression guard for the bug where any start error flipped Failed
        // + admin_deleted, forcing a needless Recreate over a funding gap.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(402u64)),
            Some("sb-broke".into()),
        );
        seed_boot_authorization(&t, seal).await;
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user".into(),
                },
            )
            .await
            .unwrap();
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.sandbox_state.lock().unwrap() = Some("stopped".into());
        *t.sandbox.fail_status.lock().unwrap() = Some(402);
        *t.sandbox.fail_msg.lock().unwrap() = Some(
            "sandbox start: 402 Payment Required — {\"error\":\"insufficient balance\"}".into(),
        );

        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("start", "sb-broke"),
            delegation: None,
            },
        )
        .await
        .expect("402 must not be a hard error");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Stopped { .. }),
            "must stay Stopped (resumable), got {:?}",
            d.container_stage
        );
        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            0,
            "must NOT reap the sandbox on a 402"
        );
        let events = t.events.events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, WsEvent::ContainerWarning { .. })),
            "expected a ContainerWarning top-up hint"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, WsEvent::ContainerFailed { .. })),
            "must NOT emit ContainerFailed on a 402"
        );
    }

    #[tokio::test]
    async fn sandbox_start_operation_in_progress_stays_stopped() {
        // daytona runs a ~90s backup after a stop and holds the sandbox lock
        // during it, so a Resume in that window gets "An operation is already
        // in progress for this resource". That's a TRANSIENT lock — the
        // sandbox is healthy and resumable once the backup finishes. The
        // deployment must stay Stopped, the sandbox must NOT be reaped, and a
        // ContainerWarning (not ContainerFailed) is emitted. Regression guard
        // for the bug where this transient lock destroyed a good container.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(7u64)),
            Some("sb-backing-up".into()),
        );
        seed_boot_authorization(&t, seal).await;
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user".into(),
                },
            )
            .await
            .unwrap();
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.sandbox_state.lock().unwrap() = Some("stopped".into());
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some(
            "Sandbox failed to start: An operation is already in progress for this resource".into(),
        );

        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("start", "sb-backing-up"),
            delegation: None,
            },
        )
        .await
        .expect("a transient in-progress lock must not be a hard error");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Stopped { .. }),
            "must stay Stopped (resumable), got {:?}",
            d.container_stage
        );
        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            0,
            "must NOT reap the sandbox over a transient backup lock"
        );
        let events = t.events.events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, WsEvent::ContainerWarning { .. })),
            "expected a ContainerWarning retry hint"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, WsEvent::ContainerFailed { .. })),
            "must NOT emit ContainerFailed on a transient lock"
        );
    }

    async fn seed_stopped_deployment(t: &TestCtx, seal: SealId, agent: u64, sandbox_id: &str) {
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(agent)),
            Some(sandbox_id.into()),
        );
        seed_boot_authorization(t, seal).await;
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user".into(),
                },
            )
            .await
            .unwrap();
    }

    fn warning_reasons(t: &TestCtx) -> Vec<String> {
        t.events
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                WsEvent::ContainerWarning { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .collect()
    }

    fn set_provider_state(t: &TestCtx, state: Option<&str>, desired: Option<&str>) {
        *t.sandbox.sandbox_state.lock().unwrap() = state.map(Into::into);
        *t.sandbox.sandbox_desired_state.lock().unwrap() = desired.map(Into::into);
    }

    async fn boot_generation(t: &TestCtx, seal: SealId) -> i64 {
        t.deployments
            .boot_authorization(seal)
            .await
            .unwrap()
            .expect("seeded boot authorization")
            .generation
    }

    /// The boot authorization a successful 0.4 create leaves: a ticket with
    /// an issue time that names the row's sandbox.
    async fn seed_boot_authorization(t: &TestCtx, seal: SealId) -> i64 {
        let generation = t
            .deployments
            .prepare_status_boot(
                seal,
                Some([1u8; 32]),
                dummy_envelope("start").wallet_address,
            )
            .await
            .unwrap()
            .expect("generation");
        let sandbox_id = t.deployments.get(seal).await.unwrap().unwrap().sandbox_id;
        t.deployments
            .boot_authorizations
            .lock()
            .unwrap()
            .get_mut(&seal)
            .unwrap()
            .sandbox_id = sandbox_id;
        generation
    }

    /// The deployment's sandbox, which an owner's start or stop names.
    async fn row_sandbox(t: &TestCtx, seal: SealId) -> String {
        t.deployments
            .get(seal)
            .await
            .unwrap()
            .and_then(|d| d.sandbox_id)
            .unwrap_or_default()
    }

    async fn run_start(t: &TestCtx, seal: SealId) -> anyhow::Result<()> {
        let sandbox = row_sandbox(t, seal).await;
        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("start", &sandbox),
            delegation: None,
            },
        )
        .await
    }

    async fn run_stop(t: &TestCtx, seal: SealId) -> anyhow::Result<()> {
        let sandbox = row_sandbox(t, seal).await;
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", &sandbox),
            delegation: None,
            },
        )
        .await
    }

    #[tokio::test]
    async fn the_owners_stop_noop_clears_the_start_mark() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 22, "sb-drain").await;
        let now = Utc::now();
        t.deployments
            .set_start_seen_at(seal, "sb-drain", Some(now))
            .await
            .unwrap();
        set_provider_state(&t, Some("started"), Some("stopped"));
        run_stop(&t, seal).await.expect("the stop is a no-op");
        assert_eq!(
            t.deployments.get(seal).await.unwrap().unwrap().start_seen_at,
            None,
            "the owner's stop no-op clears the start mark"
        );
    }

    #[tokio::test]
    async fn the_owners_failed_stop_keeps_the_start_mark_while_the_sandbox_runs() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 23, "sb-run").await;
        let now = Utc::now();
        t.deployments
            .set_start_seen_at(seal, "sb-run", Some(now))
            .await
            .unwrap();
        t.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        set_provider_state(&t, Some("started"), None);
        let err = run_stop(&t, seal).await.expect_err("the stop call fails");
        assert!(err.to_string().contains("stop refused"), "{err}");
        assert_eq!(
            t.deployments
                .get(seal)
                .await
                .unwrap()
                .unwrap()
                .start_seen_at
                .map(|t| t.timestamp()),
            Some(now.timestamp()),
            "a failed stop keeps every clock, the owner's included"
        );
    }

    #[tokio::test]
    async fn a_start_refused_not_resumable_clears_the_start_mark() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 24, "sb-nr").await;
        let now = Utc::now();
        t.deployments
            .set_start_seen_at(seal, "sb-nr", Some(now))
            .await
            .unwrap();
        t.deployments
            .boot_authorizations
            .lock()
            .unwrap()
            .get_mut(&seal)
            .unwrap()
            .sandbox_id = Some("sb-other".into());
        let err = run_start(&t, seal).await.expect_err("not resumable");
        assert!(err.to_string().contains(NOT_RESUMABLE), "{err}");
        assert_eq!(
            t.deployments.get(seal).await.unwrap().unwrap().start_seen_at,
            None,
            "a start refused with NOT_RESUMABLE clears the start mark"
        );
    }

    #[tokio::test]
    async fn a_start_or_stop_for_another_sandbox_is_not_relayed_or_recorded() {
        // The row moved to a new sandbox after /start or /stop accepted an
        // envelope for the old one (or a caller kept a stale id). Nothing is
        // relayed and nothing about the deployment changes.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 21, "sb-new").await;
        let generation = boot_generation(&t, seal).await;
        let err = run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("start", "sb-old"),
            delegation: None,
            },
        )
        .await
        .expect_err("the envelope names another sandbox");
        assert!(
            err.to_string().contains("not this agent's current sandbox"),
            "{err}"
        );
        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(boot_generation(&t, seal).await, generation);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Stopped { .. }));
        assert!(d.provision_deadline.is_none());
        assert!(warning_reasons(&t)
            .iter()
            .any(|r| r.contains("not this agent's current sandbox")));

        t.deployments
            .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
            .await
            .unwrap();
        let err = run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", "sb-old"),
            delegation: None,
            },
        )
        .await
        .expect_err("the envelope names another sandbox");
        assert!(
            err.to_string().contains("not this agent's current sandbox"),
            "{err}"
        );
        assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 0);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }));
        assert!(!emitted_container_failed(&t));
    }

    fn emitted_container_failed(t: &TestCtx) -> bool {
        t.events
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, WsEvent::ContainerFailed { .. }))
    }

    #[tokio::test]
    async fn sandbox_start_on_missing_sandbox_goes_offline_without_deleting() {
        for (state, desired, status, message) in [
            (None, None, 403, "forbidden"),
            (Some("build_failed"), None, 403, "forbidden"),
            (Some("error"), Some("destroyed"), 409, "Sandbox state change in progress"),
            (Some("error"), None, 400, "Sandbox is in an errored state"),
        ] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_stopped_deployment(&t, seal, 9, "sb-gone").await;
            t.sandbox.start_fails.store(true, Ordering::SeqCst);
            *t.sandbox.fail_status.lock().unwrap() = Some(status);
            *t.sandbox.fail_msg.lock().unwrap() = Some(message.into());
            set_provider_state(&t, state, desired);

            let res = run_start(&t, seal).await;

            assert!(
                res.is_err(),
                "{state:?}: a start that cannot work fails the job"
            );
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Failed { ref reason, .. } if reason.contains("no longer exists")),
                "{state:?}: got {:?}",
                d.container_stage
            );
            assert_eq!(d.phase, DeploymentPhase::Offline, "{state:?}");
            assert!(d.provision_deadline.is_none(), "{state:?}");
            assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
            assert!(warning_reasons(&t).is_empty(), "{state:?}");
            assert!(emitted_container_failed(&t), "{state:?}");
        }
    }

    /// The provider refuses this start, but not because of the sandbox: it still has the agent's
    /// disk, so the agent stays asleep and its owner reads what is in the way.
    #[tokio::test]
    async fn a_start_of_a_crashed_sandbox_refused_for_another_reason_leaves_the_agent_asleep() {
        for (status, message, words) in [
            (402, "insufficient balance", "insufficient sandbox balance"),
            (400, "State change in progress", "temporarily unavailable"),
            (503, "upstream", "temporarily unavailable"),
            (
                503,
                r#"{"error":"this provider has no room to start the sandbox right now; its files are kept, try again later"}"#,
                "has no room to start this sandbox right now",
            ),
            (403, "forbidden", "refused the request"),
        ] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_stopped_deployment(&t, seal, 9, "sb-crashed").await;
            t.sandbox.start_fails.store(true, Ordering::SeqCst);
            *t.sandbox.fail_status.lock().unwrap() = Some(status);
            *t.sandbox.fail_msg.lock().unwrap() = Some(message.into());
            set_provider_state(&t, Some("error"), Some("started"));

            let _ = run_start(&t, seal).await;

            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Stopped { ref reason, .. } if reason == "resume_not_started"),
                "{status} {message}: {:?}",
                d.container_stage
            );
            let told = d.last_provision_error.unwrap_or_default();
            assert!(told.starts_with("start refused: ") && told.contains(words), "{status} {message}: {told}");
            assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn a_resume_that_never_comes_up_ends_stopped_resume_not_started() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 108, "sb-never-up").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("Sandbox is not in valid state".into());
        set_provider_state(&t, Some("teleported"), Some("started"));
        run_start(&t, seal)
            .await
            .expect("an unrecognized state keeps the row Submitted");
        assert!(
            matches!(
                t.deployments.get(seal).await.unwrap().unwrap().container_stage,
                StageStatus::Submitted { .. }
            )
        );

        t.deployments
            .set_provision_deadline(
                seal,
                Some(Utc::now() - chrono::Duration::minutes(1)),
                Some("resume_not_started".into()),
            )
            .await
            .unwrap();
        let expired = t
            .deployments
            .expired_provision_candidates(Utc::now())
            .await
            .unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].seal_id, seal);
        assert_eq!(expired[0].timeout_reason.as_deref(), Some("resume_not_started"));
        assert!(t
            .deployments
            .set_provision_stage_if(
                seal,
                expired[0].sandbox_id.as_deref().unwrap_or_default(),
                Utc::now(),
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "resume_not_started".into(),
                },
            )
            .await
            .unwrap());
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        match d.container_stage {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "resume_not_started");
            }
            other => panic!("expected Stopped resume_not_started, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sandbox_start_error_with_an_unrecognized_provider_state_keeps_submitted() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 106, "sb-mystery").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("Sandbox is not in valid state".into());
        set_provider_state(&t, Some("teleported"), Some("started"));

        run_start(&t, seal)
            .await
            .expect("an unrecognized state is not proof the start failed");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Submitted { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(d.provision_deadline.is_some());
        assert!(warning_reasons(&t).is_empty());
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn a_container_that_comes_up_after_a_kept_submitted_resume_can_report() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 107, "sb-mystery-reported").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("Sandbox is not in valid state".into());
        set_provider_state(&t, Some("teleported"), Some("started"));
        run_start(&t, seal)
            .await
            .expect("an unrecognized state is not proof the start failed");
        assert!(
            matches!(
                t.deployments.get(seal).await.unwrap().unwrap().container_stage,
                StageStatus::Submitted { .. }
            ),
            "the resume kept the row Submitted"
        );

        let token = [7u8; 32];
        t.deployments
            .status_bindings
            .lock()
            .unwrap()
            .insert(seal, token);
        let accepted = t
            .deployments
            .apply_status_report(
                seal,
                token,
                StageStatus::Confirmed { at: Utc::now() },
                None,
                &attestor_shared::ContainerStatus {
                    level: attestor_shared::ContainerReportStatus::Running,
                    reason: None,
                    at: Utc::now(),
                },
            )
            .await
            .unwrap();
        assert!(accepted, "a container that reports while its row is Submitted is accepted");
        assert!(
            matches!(
                t.deployments.get(seal).await.unwrap().unwrap().container_stage,
                StageStatus::Confirmed { .. }
            )
        );
    }

    #[tokio::test]
    async fn a_start_that_changes_nothing_clears_the_start_mark() {
        for stage in [
            "confirmed",
            "submitted",
        ] {
            let stage = match stage {
                "confirmed" => StageStatus::Confirmed { at: Utc::now() },
                _ => StageStatus::Submitted {
                    tx_hash: None,
                    at: Utc::now(),
                },
            };
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(105u64)),
                Some("sb-running".into()),
            );
            t.deployments.set_container_stage(seal, stage).await.unwrap();
            t.deployments
                .by_seal
                .lock()
                .unwrap()
                .get_mut(&seal)
                .unwrap()
                .start_seen_at = Some(Utc::now());
            *t.sandbox.sandbox_state.lock().unwrap() = Some("started".into());
            *t.sandbox.sandbox_desired_state.lock().unwrap() = None;

            run_start(&t, seal).await.expect("the noop start succeeds");

            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert_eq!(d.start_seen_at, None);
            assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0);
        }
    }

    struct RereadSandbox {
        inner: Arc<ConfigurableSandbox>,
        answers: Mutex<Vec<Option<attestor_shared::SandboxInfo>>>,
    }

    impl RereadSandbox {
        fn info(state: &str, desired: Option<&str>) -> Option<attestor_shared::SandboxInfo> {
            Some(attestor_shared::SandboxInfo {
                id: "sb-rr".into(),
                state: state.into(),
                desired_state: desired.map(Into::into),
                            stop_reason: None,
            })
        }
    }

    #[async_trait::async_trait]
    impl attestor_shared::SandboxClient for RereadSandbox {
        async fn create(
            &self,
            _seal_id: SealId,
            _envelope: &SandboxEnvelope,
            _boot_ticket: Option<&str>,
        ) -> anyhow::Result<attestor_shared::SandboxCreateResponse> {
            unreachable!("the stop job never creates")
        }
        async fn start(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            self.inner.start(seal_id, envelope).await
        }
        async fn stop(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
            self.inner.stop(seal_id, envelope).await
        }
        async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.admin_delete(sandbox_id).await
        }
        async fn get_sandbox(&self, sandbox_id: &str) -> anyhow::Result<Option<attestor_shared::SandboxInfo>> {
            let next = self.answers.lock().unwrap().pop();
            match next {
                Some(answer) => Ok(answer.filter(|_| !sandbox_id.is_empty())),
                None => self.inner.get_sandbox(sandbox_id).await,
            }
        }
        async fn grant_lookup(
            &self,
            owner: Address,
            grantee: Address,
        ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
            self.inner.grant_lookup(owner, grantee).await
        }
        async fn relay_grant(
            &self,
            envelope: &SandboxEnvelope,
            body: Option<&str>,
            revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            self.inner.relay_grant(envelope, body, revoke).await
        }
        async fn start_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.start_as_app(seal_id, sandbox_id).await
        }
        async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
            self.inner.stop_as_app(seal_id, sandbox_id).await
        }
    }

    #[tokio::test]
    async fn a_stop_on_a_stopped_row_missing_or_broken_writes_failed() {
        for (state, want) in [
            (None, "the sandbox is gone"),
            (Some("build_failed"), "sandbox build_failed"),
        ] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_confirmed_deployment(&t, seal, 30, "sb-stopped-row").await;
            t.deployments
                .set_container_stage(
                    seal,
                    StageStatus::Stopped {
                        at: Utc::now(),
                        reason: "user_stop".into(),
                    },
                )
                .await
                .unwrap();
            set_provider_state(&t, state, None);
            run_stop(&t, seal)
                .await
                .unwrap_or_else(|_| panic!("the job succeeds, {state:?}"));
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            match &d.container_stage {
                StageStatus::Failed { reason, .. } => assert_eq!(reason, want, "{state:?}"),
                other => panic!("{state:?}: expected Failed, got {other:?}"),
            }
            assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 0, "{state:?}");
        }
    }

    #[tokio::test]
    async fn a_failed_stop_call_records_the_providers_own_answer() {
        for (second, stopped, reason) in [
            (RereadSandbox::info("started", Some("stopped")), true, "user_stop"),
            (RereadSandbox::info("stopped", None), true, "user_stop"),
            (RereadSandbox::info("error", Some("started")), true, "user_stop"),
            (None, false, "the sandbox is gone"),
            (RereadSandbox::info("build_failed", None), false, "sandbox build_failed"),
        ] {
            let base = make_test_ctx();
            let TestCtx {
                ctx,
                chain,
                storage,
                sandbox,
                deployments,
                events,
            } = base;
            sandbox.stop_fails.store(true, Ordering::SeqCst);
            let wrapper = Arc::new(RereadSandbox {
                inner: sandbox.clone(),
                answers: Mutex::new(vec![
                    second.clone(),
                    RereadSandbox::info("started", None),
                    RereadSandbox::info("started", None),
                ]),
            });
            let t = TestCtx {
                ctx: Ctx {
                    sandbox: wrapper.clone(),
                    ..ctx
                },
                chain,
                storage,
                sandbox,
                deployments,
                events,
            };
            let seal = dummy_seal();
            seed_confirmed_deployment(&t, seal, 31, "sb-rr").await;
            run_stop(&t, seal).await.expect("the job succeeds");
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            if stopped {
                match &d.container_stage {
                    StageStatus::Stopped { reason: got, .. } => assert_eq!(got, reason),
                    other => panic!("{second:?}: expected Stopped, got {other:?}"),
                }
            } else {
                match &d.container_stage {
                    StageStatus::Failed { reason: got, .. } => assert_eq!(got, reason, "{second:?}"),
                    other => panic!("{second:?}: expected Failed, got {other:?}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn a_missed_conditional_write_publishes_the_rows_current_state() {
        struct RowRacing {
            inner: Arc<ConfigurableSandbox>,
            repo: Arc<InMemoryDeploymentRepo>,
        }
        #[async_trait::async_trait]
        impl attestor_shared::SandboxClient for RowRacing {
            async fn create(
                &self,
                _seal_id: SealId,
                _envelope: &SandboxEnvelope,
                _boot_ticket: Option<&str>,
            ) -> anyhow::Result<attestor_shared::SandboxCreateResponse> {
                unreachable!("the stop job never creates")
            }
            async fn start(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
                self.inner.start(seal_id, envelope).await
            }
            async fn stop(&self, seal_id: SealId, envelope: &SandboxEnvelope) -> anyhow::Result<()> {
                self.inner.stop(seal_id, envelope).await
            }
            async fn admin_delete(&self, sandbox_id: &str) -> anyhow::Result<()> {
                self.inner.admin_delete(sandbox_id).await
            }
            async fn get_sandbox(
                &self,
                _sandbox_id: &str,
            ) -> anyhow::Result<Option<attestor_shared::SandboxInfo>> {
                self.repo
                    .by_seal
                    .lock()
                    .unwrap()
                    .values_mut()
                    .for_each(|d| {
                        d.container_stage = StageStatus::Confirmed { at: Utc::now() }
                    });
                Ok(None)
            }
            async fn grant_lookup(
                &self,
                owner: Address,
                grantee: Address,
            ) -> anyhow::Result<Option<attestor_shared::sandbox::SandboxGrant>> {
                self.inner.grant_lookup(owner, grantee).await
            }
            async fn relay_grant(
                &self,
                envelope: &SandboxEnvelope,
                body: Option<&str>,
                revoke: bool,
            ) -> anyhow::Result<(u16, String)> {
                self.inner.relay_grant(envelope, body, revoke).await
            }
            async fn start_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
                self.inner.start_as_app(seal_id, sandbox_id).await
            }
            async fn stop_as_app(&self, seal_id: SealId, sandbox_id: &str) -> anyhow::Result<()> {
                self.inner.stop_as_app(seal_id, sandbox_id).await
            }
        }
        let base = make_test_ctx();
        let TestCtx {
            ctx,
            chain,
            storage,
            sandbox,
            deployments,
            events,
        } = base;
        let wrapper = Arc::new(RowRacing {
            inner: sandbox.clone(),
            repo: deployments.clone(),
        });
        let t = TestCtx {
            ctx: Ctx {
                sandbox: wrapper,
                ..ctx
            },
            chain,
            storage,
            sandbox,
            deployments,
            events,
        };
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 32, "sb-race").await;
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user_stop".into(),
                },
            )
            .await
            .unwrap();
        run_stop(&t, seal).await.expect("the job succeeds");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Confirmed { .. }),
            "{:?}",
            d.container_stage
        );
        let events = t.events.events.lock().unwrap();
        assert!(
            events.iter().any(|e| matches!(e, WsEvent::ContainerRunning { .. })),
            "the job publishes the row's current state, never Ok with nothing: {:?}",
            events.iter().map(|e| e.seal_id()).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn sandbox_start_error_with_lookup_failure_keeps_submitted() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 12, "sb-unknown").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("Sandbox is not in valid state".into());
        t.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);

        run_start(&t, seal)
            .await
            .expect("a failed lookup is not proof the start failed");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Submitted { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(d.provision_deadline.is_some());
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert!(warning_reasons(&t).is_empty());
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn sandbox_start_unacknowledged_stays_stopped_with_ack_hint() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 10, "sb-unacked").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(402);
        *t.sandbox.fail_msg.lock().unwrap() = Some("provider not acknowledged by user".into());
        set_provider_state(&t, Some("stopped"), Some("stopped"));

        let res = run_start(&t, seal).await;

        assert!(res.is_err());
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Stopped { .. }));
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        let reasons = warning_reasons(&t);
        assert_eq!(reasons.len(), 1);
        assert!(reasons[0].contains("acknowledge"), "{}", reasons[0]);
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn sandbox_start_error_with_provider_started_stays_submitted() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 11, "sb-lost-response").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(401);
        *t.sandbox.fail_msg.lock().unwrap() = Some("nonce already used".into());

        run_start(&t, seal)
            .await
            .expect("a start the provider reports as running succeeds");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Submitted { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(d.provision_deadline.is_some());
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert!(warning_reasons(&t).is_empty());
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn sandbox_start_error_while_restore_pending_stays_submitted() {
        for (state, desired) in [
            ("archived", Some("started")),
            ("restoring", Some("started")),
            ("restoring", None),
            ("pulling_snapshot", None),
        ] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_stopped_deployment(&t, seal, 13, "sb-restoring").await;
            t.sandbox.start_fails.store(true, Ordering::SeqCst);
            *t.sandbox.fail_status.lock().unwrap() = Some(409);
            *t.sandbox.fail_msg.lock().unwrap() = Some("Sandbox state change in progress".into());
            set_provider_state(&t, Some(state), desired);

            run_start(&t, seal)
                .await
                .expect("a start already under way succeeds");

            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Submitted { .. }),
                "{state}/{desired:?}: got {:?}",
                d.container_stage
            );
            assert!(d.provision_deadline.is_some(), "{state}/{desired:?}");
            assert!(warning_reasons(&t).is_empty(), "{state}/{desired:?}");
        }
    }

    #[tokio::test]
    async fn a_start_that_arrived_twice_leaves_the_agent_stopped_and_says_nothing() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 14, "sb-stopped").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() =
            Some("the signed request was used already; sign again".into());
        set_provider_state(&t, Some("stopped"), Some("stopped"));

        let err = run_start(&t, seal).await.unwrap_err();

        assert!(err.to_string().contains("used already"), "{err}");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Stopped { .. }),
            "the agent looks as if it were starting: {:?}",
            d.container_stage
        );
        assert!(d.provision_deadline.is_none());
        assert_eq!(d.last_provision_error, None);
        assert_eq!(warning_reasons(&t), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_start_that_did_nothing_says_why_in_the_row() {
        for (status, message, says) in [
            (402, "insufficient balance", "insufficient sandbox balance"),
            (409, "conflict", "temporarily unavailable"),
            (403, "forbidden", "the sandbox provider refused the request"),
        ] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_stopped_deployment(&t, seal, 14, "sb-stopped").await;
            t.sandbox.start_fails.store(true, Ordering::SeqCst);
            *t.sandbox.fail_status.lock().unwrap() = Some(status);
            *t.sandbox.fail_msg.lock().unwrap() = Some(message.into());
            set_provider_state(&t, Some("stopped"), Some("stopped"));

            let _ = run_start(&t, seal).await;

            let d = t.deployments.get(seal).await.unwrap().unwrap();
            let words = d.last_provision_error.unwrap_or_default();
            assert!(
                words.starts_with("start refused: ") && words.contains(says),
                "{status} {message}: {words:?}"
            );
            assert!(d.last_provision_error_at.is_some(), "{status}");
            assert_eq!(warning_reasons(&t), [words], "{status}");
        }
    }

    #[tokio::test]
    async fn sandbox_start_refused_while_stop_pending_stays_stopped() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_stopped_deployment(&t, seal, 14, "sb-stopping").await;
        t.sandbox.start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("State change in progress".into());
        set_provider_state(&t, Some("started"), Some("stopped"));

        run_start(&t, seal)
            .await
            .expect("a transient refusal does not fail the job");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Stopped { ref reason, .. } if reason == "resume_not_started"),
            "got {:?}",
            d.container_stage
        );
        assert!(d.provision_deadline.is_none());
        let reasons = warning_reasons(&t);
        assert_eq!(reasons.len(), 1);
        assert!(
            reasons[0].contains("temporarily unavailable"),
            "{}",
            reasons[0]
        );
    }

    #[tokio::test]
    async fn sandbox_recreate_insufficient_balance_warns_not_hard_fail() {
        // 402 on recreate: no sandbox was created, so it lands in the Failed
        // (bring-back-online) bucket — but with a ContainerWarning top-up
        // hint and WITHOUT bailing, distinct from a generic create failure
        // which bails as a hard error. No reap either.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(402u64)),
            Some("sb-old".into()),
        );
        t.sandbox.create_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(402);
        *t.sandbox.fail_msg.lock().unwrap() = Some(
            "sandbox create: 402 Payment Required — {\"error\":\"insufficient balance\"}".into(),
        );

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("402 recreate must return Ok, not bail");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Failed { .. }),
            "recreate 402 → Failed bucket, got {:?}",
            d.container_stage
        );
        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            0,
            "recreate 402 must not reap"
        );
        let events = t.events.events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, WsEvent::ContainerWarning { .. })),
            "expected a ContainerWarning top-up hint"
        );
    }

    #[tokio::test]
    async fn sandbox_recreate_create_failure_marks_failed_and_bails() {
        // Daytona errors during recreate must (a) flip container_stage
        // to Failed (b) emit ContainerFailed (c) propagate the error so
        // the worker JobQueue can mark the job failed. The bug we want
        // to catch: a "swallow-on-error" refactor that returns Ok() and
        // leaves container_stage as Submitted forever.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(12u64)),
            Some("sb-old".into()),
        );
        t.sandbox.create_fails.store(true, Ordering::SeqCst);

        let err = handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("recreate") || err.contains("fail"),
            "got: {err}"
        );

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Failed { .. }),
            "container stage must be Failed after recreate error"
        );
        assert_eq!(
            d.sandbox_id.as_deref(),
            Some("sb-old"),
            "sandbox_id must NOT be overwritten when create errors"
        );
        let events = t.events.events.lock().unwrap();
        let failed = events
            .iter()
            .any(|e| matches!(e, WsEvent::ContainerFailed { .. }));
        assert!(failed, "ContainerFailed not emitted");
    }

    #[tokio::test]
    async fn sandbox_recreate_succeeds_even_if_agent_card_url_refresh_skipped() {
        // refresh_agent_card_url bails when agent_card is empty (Phase 2
        // never ran). That bail is documented as non-fatal — the
        // recreate flow itself must still return Ok and set the new
        // sandbox_id. Bug we'd catch: the warning becomes a hard error.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(13u64)),
            None,
        );
        // agent_card stays as empty object (Default::default()).

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate must succeed despite empty card cache");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
    }

    // ── SandboxStart / SandboxStop double-click guards ──────────────────

    #[tokio::test]
    async fn sandbox_start_noop_when_already_confirmed() {
        // Confirmed and the provider reports the sandbox started: an earlier
        // start already took effect, so the job must not grant a new boot
        // generation or call sandbox.start again.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(101u64)),
            Some("sb-running".into()),
        );
        t.deployments
            .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
            .await
            .unwrap();
        let generation = seed_boot_authorization(&t, seal).await;

        run_start(&t, seal).await.expect("noop must return Ok");

        assert_eq!(
            t.sandbox.start_calls.load(Ordering::SeqCst),
            0,
            "pre-check must skip sandbox.start when already Confirmed"
        );
        assert_eq!(t.sandbox.get_sandbox_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(boot_generation(&t, seal).await, generation);
    }

    #[tokio::test]
    async fn sandbox_start_noop_when_already_submitted() {
        // Submitted = previous start/recreate already hit sandbox.start
        // but container hasn't yet POSTed /provision. The provider can still
        // report the sandbox archived, restoring or creating at this point.
        for state in ["started", "archived", "restoring", "creating"] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(102u64)),
                Some("sb-starting".into()),
            );
            t.deployments
                .set_container_stage(
                    seal,
                    StageStatus::Submitted {
                        tx_hash: None,
                        at: Utc::now(),
                    },
                )
                .await
                .unwrap();
            let generation = seed_boot_authorization(&t, seal).await;
            set_provider_state(&t, Some(state), None);

            run_start(&t, seal).await.expect("noop must return Ok");

            assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0, "{state}");
            assert_eq!(
                t.sandbox.get_sandbox_calls.load(Ordering::SeqCst),
                0,
                "{state}"
            );
            assert_eq!(boot_generation(&t, seal).await, generation, "{state}");
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Submitted { .. }),
                "{state}"
            );
        }
    }

    #[tokio::test]
    async fn sandbox_start_proceeds_when_stopped() {
        // Stopped → legitimate /start to resume. Pre-check must NOT
        // short-circuit; sandbox.start must be called.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(103u64)),
            Some("sb-stopped".into()),
        );
        seed_boot_authorization(&t, seal).await;
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user".into(),
                },
            )
            .await
            .unwrap();

        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("start", "sb-stopped"),
            delegation: None,
            },
        )
        .await
        .expect("start must succeed");

        assert_eq!(
            t.sandbox.start_calls.load(Ordering::SeqCst),
            1,
            "Stopped → fall through to sandbox.start"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Submitted { .. }));
    }

    #[tokio::test]
    async fn sandbox_start_of_a_sandbox_without_a_v3_ticket_is_not_started() {
        // No boot authorization (created before AgenticID 1.3), or a ticket
        // without an issue time (created under AgenticID 1.3): neither runtime
        // can provision.
        for ticket_issued_at in [None, Some(None)] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(104u64)),
                Some("sb-old".into()),
            );
            if let Some(issued_at) = ticket_issued_at {
                seed_boot_authorization(&t, seal).await;
                t.deployments
                    .boot_authorizations
                    .lock()
                    .unwrap()
                    .get_mut(&seal)
                    .unwrap()
                    .ticket_issued_at = issued_at;
            }
            t.deployments
                .set_container_stage(
                    seal,
                    StageStatus::Stopped {
                        at: Utc::now(),
                        reason: "user".into(),
                    },
                )
                .await
                .unwrap();

            let err = run_start(&t, seal).await.expect_err("must not start");
            assert!(err.to_string().contains("reset the agent"), "{err}");
            assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0);
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Stopped { .. }),
                "got {:?}",
                d.container_stage
            );
            assert!(d.provision_deadline.is_none());
            assert!(warning_reasons(&t)
                .iter()
                .any(|r| r.contains("before AgentDNA 0.4")));
        }
    }

    #[tokio::test]
    async fn sandbox_start_after_a_failed_reset_does_not_resume_the_previous_sandbox() {
        // A reset issues a new ticket before its create. When the create
        // fails, the row still names the previous sandbox, which holds the
        // superseded ticket and can never provision: a resume must not start
        // it.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 105, "sb-previous").await;
        t.sandbox.create_fails.store(true, Ordering::SeqCst);
        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect_err("the create fails");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("sb-previous"));
        let auth = t
            .deployments
            .boot_authorization(seal)
            .await
            .unwrap()
            .unwrap();
        assert!(
            auth.ticket_issued_at.is_some(),
            "the reset issued a new ticket"
        );
        assert!(auth.sandbox_id.is_none(), "no sandbox holds it");

        let err = run_start(&t, seal).await.expect_err("must not start");
        assert!(err.to_string().contains("reset the agent"), "{err}");
        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Failed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(d.provision_deadline.is_none());
    }

    #[tokio::test]
    async fn sandbox_start_resumes_the_sandbox_a_reset_created() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 106, "sb-previous").await;
        *t.sandbox.create_id.lock().unwrap() = "sb-new".into();
        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("the create succeeds");
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user".into(),
                },
            )
            .await
            .unwrap();

        run_start(&t, seal).await.expect("the new sandbox resumes");
        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 1);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("sb-new"));
        assert!(matches!(d.container_stage, StageStatus::Submitted { .. }));
    }

    async fn seed_confirmed_deployment(t: &TestCtx, seal: SealId, agent: u64, sandbox_id: &str) {
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(agent)),
            Some(sandbox_id.into()),
        );
        seed_boot_authorization(t, seal).await;
        t.deployments
            .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sandbox_start_proceeds_when_confirmed_but_provider_archived() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 106, "sb-archived").await;
        let generation = seed_boot_authorization(&t, seal).await;
        set_provider_state(&t, Some("archived"), Some("archived"));

        run_start(&t, seal).await.expect("start must succeed");

        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 1);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Submitted { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(boot_generation(&t, seal).await > generation);
    }

    #[tokio::test]
    async fn sandbox_start_proceeds_when_confirmed_but_sandbox_missing() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 110, "sb-missing").await;
        set_provider_state(&t, None, None);

        run_start(&t, seal).await.expect("start must succeed");

        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sandbox_start_noop_when_confirmed_and_start_pending() {
        for (state, desired) in [
            ("archived", Some("started")),
            ("restoring", Some("started")),
            ("restoring", None),
            ("creating", None),
        ] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_confirmed_deployment(&t, seal, 111, "sb-restoring").await;
            let generation = seed_boot_authorization(&t, seal).await;
            set_provider_state(&t, Some(state), desired);

            run_start(&t, seal).await.expect("noop must return Ok");

            assert_eq!(
                t.sandbox.start_calls.load(Ordering::SeqCst),
                0,
                "{state}/{desired:?}"
            );
            assert_eq!(
                boot_generation(&t, seal).await,
                generation,
                "{state}/{desired:?}"
            );
        }
    }

    #[tokio::test]
    async fn sandbox_start_noop_when_confirmed_and_lookup_fails() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 107, "sb-unknown").await;
        let generation = seed_boot_authorization(&t, seal).await;
        t.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);

        run_start(&t, seal).await.expect("noop must return Ok");

        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Confirmed { .. }));
        assert_eq!(boot_generation(&t, seal).await, generation);
    }

    #[tokio::test]
    async fn sandbox_stop_error_with_provider_archived_records_stopped() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 108, "sb-archived").await;
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        set_provider_state(&t, Some("archived"), Some("archived"));

        run_stop(&t, seal)
            .await
            .expect("stop of a sandbox the provider reports archived succeeds");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Stopped { ref reason, .. } if reason == "user_stop"),
            "got {:?}",
            d.container_stage
        );
        assert!(t
            .events
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, WsEvent::ContainerStopped { .. })));
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn sandbox_stop_refused_while_start_pending_keeps_stage() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 112, "sb-restoring").await;
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("State change in progress".into());
        set_provider_state(&t, Some("archived"), Some("started"));

        run_stop(&t, seal)
            .await
            .expect_err("StartPending is not a no-op view: a failed call fails the job");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Confirmed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert_eq!(warning_reasons(&t).len(), 1);
        assert!(!t
            .events
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, WsEvent::ContainerStopped { .. })));
    }

    #[tokio::test]
    async fn sandbox_stop_transport_error_keeps_stage() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 113, "sb-running").await;
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);

        run_stop(&t, seal)
            .await
            .expect_err("a transport error never ends silently: the job fails");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Confirmed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert_eq!(warning_reasons(&t).len(), 1);
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn a_refused_stop_while_the_provider_keeps_running_fails_the_job() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 115, "sb-running").await;
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(403);
        *t.sandbox.fail_msg.lock().unwrap() = Some("forbidden".into());
        set_provider_state(&t, Some("started"), None);

        run_stop(&t, seal)
            .await
            .expect_err("a refused stop never ends silently: the job fails with its reason");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Confirmed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(
            d.last_provision_error
                .as_deref()
                .is_some_and(|r| r.starts_with("stop refused: ")),
            "got {:?}",
            d.last_provision_error
        );
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn a_failed_owner_stop_keeps_the_start_mark() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 121, "sb-creating").await;
        let now = Utc::now();
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            let d = rows.get_mut(&seal).unwrap();
            d.container_stage = StageStatus::Submitted {
                tx_hash: None,
                at: now,
            };
            d.provision_deadline = Some(now);
            d.provision_timeout_reason = Some("resume_not_started".into());
            d.start_seen_at = Some(now - chrono::Duration::minutes(31));
        }
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("State change in progress".into());
        set_provider_state(&t, Some("creating"), None);

        run_stop(&t, seal)
            .await
            .expect_err("a failed stop never ends silently and never clears the start mark");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            d.start_seen_at.is_some(),
            "a failed owner stop keeps the mark"
        );
    }

    #[tokio::test]
    async fn a_stop_refused_with_not_running_text_while_the_provider_keeps_running_is_not_stopped() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 116, "sb-running").await;
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        *t.sandbox.fail_msg.lock().unwrap() = Some("Instance not running".into());
        set_provider_state(&t, Some("started"), None);

        run_stop(&t, seal)
            .await
            .expect_err("the provider's own state, not the refusal text, decides the row; the job still fails");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Confirmed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(
            d.last_provision_error
                .as_deref()
                .is_some_and(|r| r.starts_with("stop refused: ")),
            "got {:?}",
            d.last_provision_error
        );
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn a_refused_stop_with_an_unreadable_provider_keeps_the_stage_and_fails_the_job() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 117, "sb-unreadable").await;
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(403);
        *t.sandbox.fail_msg.lock().unwrap() = Some("forbidden".into());
        t.sandbox.get_sandbox_fails.store(true, Ordering::SeqCst);

        run_stop(&t, seal)
            .await
            .expect_err("Unknown still calls stop, and a failed call fails the job");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Confirmed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert_eq!(warning_reasons(&t).len(), 1);
        assert!(!emitted_container_failed(&t));
    }

    #[tokio::test]
    async fn a_stop_of_a_sandbox_the_provider_reports_broken_records_failed_without_a_call() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 118, "sb-broken").await;
        set_provider_state(&t, Some("build_failed"), None);

        run_stop(&t, seal)
            .await
            .expect("a sandbox the provider reports broken is recorded Failed, without a call");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Failed { ref reason, .. } if reason == "sandbox build_failed"),
            "got {:?}",
            d.container_stage
        );
        assert!(emitted_container_failed(&t));
        assert_eq!(
            t.sandbox.stop_calls.load(Ordering::SeqCst),
            0,
            "Broken makes no provider call"
        );
    }

    /// It does not run, so there is nothing to call, and the agent can be started again.
    #[tokio::test]
    async fn a_stop_of_a_crashed_sandbox_puts_the_agent_to_sleep_without_a_call() {
        for asleep_already in [false, true] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            if asleep_already {
                seed_stopped_deployment(&t, seal, 118, "sb-crashed").await;
            } else {
                seed_confirmed_deployment(&t, seal, 118, "sb-crashed").await;
            }
            set_provider_state(&t, Some("error"), Some("started"));

            run_stop(&t, seal).await.expect("the job succeeds");

            let d = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Stopped { .. }),
                "{asleep_already}: {:?}",
                d.container_stage
            );
            assert!(!emitted_container_failed(&t), "{asleep_already}");
            assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 0, "{asleep_already}");
        }
    }

    #[tokio::test]
    async fn a_stop_of_a_missing_sandbox_records_failed_without_a_call() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 119, "sb-gone").await;
        set_provider_state(&t, None, None);

        run_stop(&t, seal)
            .await
            .expect("a missing sandbox is recorded Failed, without a call");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Failed { ref reason, .. } if reason == "the sandbox is gone"),
            "got {:?}",
            d.container_stage
        );
        assert!(emitted_container_failed(&t));
        assert_eq!(
            t.sandbox.stop_calls.load(Ordering::SeqCst),
            0,
            "Missing makes no provider call"
        );
    }

    #[tokio::test]
    async fn a_refused_stop_while_the_sandbox_runs_keeps_the_failed_row() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_confirmed_deployment(&t, seal, 120, "sb-running").await;
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "provision failed before owner stopped compute".into(),
                },
            )
            .await
            .unwrap();
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(403);
        *t.sandbox.fail_msg.lock().unwrap() = Some("forbidden".into());
        set_provider_state(&t, Some("started"), None);

        run_stop(&t, seal)
            .await
            .expect_err("a refused stop fails the job, whatever row it found");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Failed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(
            d.last_provision_error
                .as_deref()
                .is_some_and(|r| r.starts_with("stop refused: ")),
            "got {:?}",
            d.last_provision_error
        );
        assert!(warning_reasons(&t)
            .iter()
            .any(|r| r.starts_with("stop refused: ")));
        assert!(!emitted_container_failed(&t));
    }

    #[test]
    fn provider_view_reads_state_and_desired_state() {
        let cases = [
            ("started", None, ProviderView::Running),
            ("started", Some("started"), ProviderView::Running),
            ("starting", None, ProviderView::StartStuck),
            ("restoring", None, ProviderView::StartStuck),
            ("creating", None, ProviderView::StartStuck),
            ("pulling_snapshot", None, ProviderView::StartStuck),
            ("pending_build", None, ProviderView::StartStuck),
            ("building_snapshot", None, ProviderView::StartStuck),
            ("pending", None, ProviderView::StartStuck),
            ("starting", Some("stopped"), ProviderView::Draining),
            ("restoring", Some("started"), ProviderView::StartPending),
            ("starting", Some("started"), ProviderView::StartPending),
            ("pending", Some("started"), ProviderView::StartPending),
            ("archived", Some("started"), ProviderView::StartPending),
            ("stopped", Some("started"), ProviderView::StartPending),
            ("stopping", Some("started"), ProviderView::StartPending),
            ("archiving", Some("started"), ProviderView::StartPending),
            ("stopped", None, ProviderView::Down),
            ("stopping", None, ProviderView::Down),
            ("archived", Some("archived"), ProviderView::Down),
            ("archiving", None, ProviderView::Down),
            ("archived", None, ProviderView::Down),
            ("stopped", Some("stopped"), ProviderView::Down),
            ("error", Some("started"), ProviderView::Crashed),
            ("error", None, ProviderView::Crashed),
            ("error", Some("destroyed"), ProviderView::Broken),
            ("build_failed", None, ProviderView::Broken),
            ("build_failed", Some("started"), ProviderView::Broken),
            ("destroying", None, ProviderView::Broken),
            ("destroyed", Some("started"), ProviderView::Broken),
            ("stopped", Some("destroyed"), ProviderView::Broken),
            ("unknown", None, ProviderView::Unknown),
            ("teleported", None, ProviderView::Unknown),
            ("teleported", Some("stopped"), ProviderView::Unknown),
            ("teleported", Some("archived"), ProviderView::Unknown),
            ("teleported", Some("started"), ProviderView::Unknown),
            ("weird", Some("stopped"), ProviderView::Unknown),
            ("started", Some("stopped"), ProviderView::Draining),
            ("starting", Some("archived"), ProviderView::Draining),
        ];
        for (state, desired, want) in cases {
            assert_eq!(
                ProviderView::of(state, desired),
                want,
                "{state}/{desired:?}"
            );
        }
    }

    #[test]
    fn classify_resume_failure_maps_each_cause_to_its_remediation() {
        let unavailable = "temporarily unavailable";
        let cases = [
            (Some(402), "provider not acknowledged", "acknowledge", false),
            (Some(402), "Not Acknowledged", "acknowledge", false),
            (Some(402), "insufficient balance", "deposit", true),
            (Some(402), "", "deposit", true),
            (Some(401), "nonce already used", "fresh signature", false),
            (Some(403), "forbidden", "if it persists", false),
            (Some(409), "conflict", unavailable, true),
            (Some(429), "slow down", unavailable, true),
            (Some(502), "rpc", unavailable, true),
            (Some(400), "already in progress", unavailable, true),
            (
                None,
                "owner envelope targets another provider",
                "fresh signature",
                false,
            ),
            (Some(404), "Sandbox not found", "could not resume", false),
            (Some(400), "invalid request", "could not resume", false),
        ];
        for (status, message, hint, transient) in cases {
            let e: anyhow::Error = SandboxError {
                op: "start".into(),
                status,
                message: message.into(),
            }
            .into();
            let got = classify_resume_failure(&e, &ProviderView::Down);
            assert!(got.hint.contains(hint), "{e}: {}", got.hint);
            assert_eq!(got.transient, transient, "{e}");
        }
        let transport = classify_resume_failure(
            &anyhow::anyhow!("sandbox start: timed out"),
            &ProviderView::Unknown,
        );
        assert!(transport.hint.contains(unavailable));
        assert!(transport.transient);
        for view in [ProviderView::Missing, ProviderView::Broken] {
            let got = classify_resume_failure(
                &SandboxError::new("start", 502, "bad gateway").into(),
                &view,
            );
            assert!(
                got.hint.contains("bring the agent online"),
                "{view:?}: {}",
                got.hint
            );
            assert!(!got.transient, "{view:?}");
        }
        for (status, message, lost) in [
            (400, "Sandbox is in an errored state", true),
            (400, "State change in progress", false),
            (402, "insufficient balance", false),
            (403, "forbidden", false),
            (409, "conflict", false),
            (502, "bad gateway", false),
        ] {
            let e: anyhow::Error = SandboxError::new("start", status, message).into();
            let got = classify_resume_failure(&e, &ProviderView::Crashed);
            assert_eq!(is_lost(&e, &ProviderView::Crashed), lost, "{e}");
            assert_eq!(got.hint.contains("bring the agent online"), lost, "{e}: {}", got.hint);
            assert_eq!(got == classify_resume_failure(&e, &ProviderView::Down), !lost, "{e}");
        }
        let broker_errors: Vec<(u16, &str)> = vec![
            (403, "grantee_not_allowed"),
            (403, "payer_moved"),
            (409, "no_provider"),
            (400, "bad_request"),
            (400, "Sandbox is in an errored state"),
            (400, "Sandbox state change in progress"),
            (500, "backend_down"),
            (404, "not_found"),
        ];
        let views = [
            ProviderView::Running,
            ProviderView::StartPending,
            ProviderView::StartStuck,
            ProviderView::Down,
            ProviderView::Draining,
            ProviderView::Unknown,
            ProviderView::Crashed,
            ProviderView::Missing,
            ProviderView::Broken,
        ];
        for (status, code) in broker_errors {
            let broker = attestor_shared::broker::BrokerError {
                op: "start".into(),
                status,
                code: code.into(),
                detail: String::new(),
                excluded_max_hourly: 0,
            };
            let error: anyhow::Error = broker.clone().into();
            for view in &views {
                let got = classify_resume_failure(&error, view);
                if matches!(view, ProviderView::Missing | ProviderView::Broken)
                    || (status == 404 && code == "not_found")
                    || (*view == ProviderView::Crashed && code == "Sandbox is in an errored state")
                {
                    assert!(
                        got.hint.contains("bring the agent online"),
                        "{broker} {view:?}: {}",
                        got.hint
                    );
                    assert!(!got.transient, "{broker} {view:?}");
                } else {
                    assert_eq!(got.hint, broker.sentence(), "{view:?}");
                    assert_eq!(got.transient, broker.is_transient(), "{view:?}");
                }
            }
        }
    }

    #[tokio::test]
    async fn an_owner_stop_reaches_a_sandbox_the_provider_still_runs_whatever_the_row_says() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(104u64)),
            Some("sb-x".into()),
        );
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "prior_stop".into(),
                },
            )
            .await
            .unwrap();
        set_provider_state(&t, Some("started"), None);

        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", "sb-x"),
            delegation: None,
            },
        )
        .await
        .expect("a stopped row whose sandbox still runs is stopped again");

        assert_eq!(
            t.sandbox.stop_calls.load(Ordering::SeqCst),
            1,
            "the provider's own report decides, not the row"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Stopped { .. }));
    }

    #[tokio::test]
    async fn a_stop_on_a_stopped_row_the_provider_holds_down_publishes_its_state() {
        for (state, desired) in [("stopped", None), ("started", Some("stopped")), ("error", None)] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(105u64)),
                Some("sb-x".into()),
            );
            t.deployments
                .set_container_stage(
                    seal,
                    StageStatus::Stopped {
                        at: Utc::now(),
                        reason: "prior_stop".into(),
                    },
                )
                .await
                .unwrap();
            t.events.events.lock().unwrap().clear();
            set_provider_state(&t, Some(state), desired);

            run(
                &t.ctx,
                JobPayload::SandboxStop {
                    seal_id: seal,
                    sandbox_envelope: dummy_envelope_for("stop", "sb-x"),
                    delegation: None,
                },
            )
            .await
            .expect("a stop on a stopped row must return Ok");

            assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 0, "{state}/{desired:?}");
            let events = t.events.events.lock().unwrap();
            assert!(
                events.iter().any(|e| matches!(
                    e,
                    WsEvent::ContainerStopped { seal_id, reason } if *seal_id == seal && reason == "prior_stop"
                )),
                "{state}/{desired:?}: the row's Stopped state must be published, got {events:?}"
            );
        }
    }

    #[tokio::test]
    async fn sandbox_stop_noop_when_already_stopped() {
        // Double-click on Stop. The string-match fallback in the handler
        // would also catch this on sandbox's error response, but the
        // local-state pre-check skips the round-trip entirely and stays
        // robust if sandbox changes its error wording.
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(104u64)),
            Some("sb-x".into()),
        );
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "prior_stop".into(),
                },
            )
            .await
            .unwrap();
        set_provider_state(&t, Some("stopped"), None);

        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", "sb-x"),
            delegation: None,
            },
        )
        .await
        .expect("noop must return Ok");

        assert_eq!(
            t.sandbox.stop_calls.load(Ordering::SeqCst),
            0,
            "pre-check must skip sandbox.stop when already Stopped"
        );
    }

    #[tokio::test]
    async fn sandbox_stop_records_completion_for_disabled_and_legacy_boots() {
        for legacy in [false, true] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_confirmed_deployment(&t, seal, 105, "sb-old-boot").await;
            if legacy {
                t.deployments
                    .boot_authorizations
                    .lock()
                    .unwrap()
                    .remove(&seal);
                t.deployments
                    .status_bindings
                    .lock()
                    .unwrap()
                    .insert(seal, [9; 32]);
            } else {
                t.deployments
                    .set_container_stage(
                        seal,
                        StageStatus::Failed {
                            at: Utc::now(),
                            reason: "provision failed before owner stopped compute".into(),
                        },
                    )
                    .await
                    .unwrap();
                assert!(
                    !t.deployments
                        .boot_authorization(seal)
                        .await
                        .unwrap()
                        .unwrap()
                        .enabled
                );
            }
            run_stop(&t, seal)
                .await
                .expect("the provider stopped the current sandbox");
            assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 1);
            let deployment = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(deployment.container_stage,
                StageStatus::Stopped { ref reason, .. } if reason == "user_stop"),
                "legacy={legacy}: {:?}",
                deployment.container_stage
            );
            assert!(t.events.events.lock().unwrap().iter().any(|event|
                matches!(event, WsEvent::ContainerStopped { seal_id, .. } if *seal_id == seal)));
        }
    }

    #[tokio::test]
    async fn a_refused_stop_for_disabled_and_legacy_boots_keeps_the_stage_and_records_the_refusal() {
        for legacy in [false, true] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_confirmed_deployment(&t, seal, 105, "sb-old-boot").await;
            if legacy {
                t.deployments
                    .boot_authorizations
                    .lock()
                    .unwrap()
                    .remove(&seal);
                t.deployments
                    .status_bindings
                    .lock()
                    .unwrap()
                    .insert(seal, [9; 32]);
            } else {
                t.deployments
                    .set_container_stage(
                        seal,
                        StageStatus::Failed {
                            at: Utc::now(),
                            reason: "old boot could not provision".into(),
                        },
                    )
                    .await
                    .unwrap();
            }
            t.sandbox.stop_fails.store(true, Ordering::SeqCst);
            *t.sandbox.fail_status.lock().unwrap() = Some(400);
            *t.sandbox.fail_msg.lock().unwrap() = Some("permanent provider refusal".into());
            set_provider_state(&t, Some("started"), Some("started"));
            run_stop(&t, seal)
                .await
                .expect_err("a refused stop fails the job for any boot");
            let deployment = t.deployments.get(seal).await.unwrap().unwrap();
            assert!(
                deployment
                    .last_provision_error
                    .as_deref()
                    .is_some_and(|r| r.starts_with("stop refused: ")),
                "legacy={legacy}: {:?}",
                deployment.last_provision_error
            );
            if legacy {
                assert!(
                    matches!(deployment.container_stage, StageStatus::Confirmed { .. }),
                    "legacy={legacy}: {:?}",
                    deployment.container_stage
                );
            } else {
                assert!(
                    matches!(deployment.container_stage, StageStatus::Failed { .. }),
                    "legacy={legacy}: a refused stop keeps the row: {:?}",
                    deployment.container_stage
                );
            }
            assert!(!emitted_container_failed(&t));
        }
    }

    #[tokio::test]
    async fn sandbox_stop_records_outcomes_without_a_boot_despite_grant_history() {
        for refused in [false, true] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_confirmed_deployment(&t, seal, 105, "sb-owner-legacy").await;
            t.deployments
                .boot_authorizations
                .lock()
                .unwrap()
                .remove(&seal);
            t.deployments.status_bindings.lock().unwrap().remove(&seal);
            t.deployments.operator_grants.lock().unwrap().insert(
                seal,
                attestor_shared::auth::operator::OperatorGrant {
                    version: 1,
                    owner: Address::ZERO,
                    signed_message_b64: String::new(),
                    signature: Bytes::new(),
                    checkpoint_acceptance: None,
                },
            );
            if refused {
                t.sandbox.stop_fails.store(true, Ordering::SeqCst);
                *t.sandbox.fail_status.lock().unwrap() = Some(400);
                *t.sandbox.fail_msg.lock().unwrap() = Some("permanent provider refusal".into());
                set_provider_state(&t, Some("started"), Some("started"));
            }
            let outcome = run_stop(&t, seal).await;
            if refused {
                outcome.expect_err("a refused stop fails the job, boot or no boot");
            } else {
                outcome.expect("without a refusal the stop resolves");
            }
            let deployment = t.deployments.get(seal).await.unwrap().unwrap();
            if refused {
                assert!(
                    matches!(deployment.container_stage, StageStatus::Confirmed { .. }),
                    "{:?}",
                    deployment.container_stage
                );
                assert!(
                    deployment
                        .last_provision_error
                        .as_deref()
                        .is_some_and(|r| r.starts_with("stop refused: ")),
                    "{:?}",
                    deployment.last_provision_error
                );
            } else {
                assert!(matches!(
                    deployment.container_stage,
                    StageStatus::Stopped { .. }
                ));
                assert!(t.events.events.lock().unwrap().iter().any(|event|
                    matches!(event, WsEvent::ContainerStopped { seal_id, .. } if *seal_id == seal)));
            }
        }
    }

    enum StopCell {
        Stopped,
    }

    #[tokio::test]
    async fn the_owners_stop_table_cells() {
        for (state, desired, calls, want) in [
            ("restoring", Some("started"), 1, StopCell::Stopped),
            ("archived", Some("started"), 1, StopCell::Stopped),
            ("creating", None, 1, StopCell::Stopped),
            ("teleported", None, 1, StopCell::Stopped),
            ("started", Some("stopped"), 0, StopCell::Stopped),
            ("archived", None, 0, StopCell::Stopped),
        ] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(105u64)),
                Some("sb-cell".into()),
            );
            t.deployments
                .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
                .await
                .unwrap();
            set_provider_state(&t, Some(state), desired);

            run(
                &t.ctx,
                JobPayload::SandboxStop {
                    seal_id: seal,
                    sandbox_envelope: dummy_envelope_for("stop", "sb-cell"),
                    delegation: None,
                },
            )
            .await
            .expect("the table's owner-stop column resolves every view");

            assert_eq!(
                t.sandbox.stop_calls.load(Ordering::SeqCst),
                calls,
                "{state}/{desired:?}"
            );
            let d = t.deployments.get(seal).await.unwrap().unwrap();
            match want {
                StopCell::Stopped => {
                    assert!(
                        matches!(
                            d.container_stage,
                            StageStatus::Stopped { ref reason, .. } if reason == "user_stop"
                        ),
                        "{state}/{desired:?}: got {:?}",
                        d.container_stage
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn sandbox_stop_proceeds_when_confirmed() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(105u64)),
            Some("sb-running".into()),
        );
        t.deployments
            .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
            .await
            .unwrap();

        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", "sb-running"),
            delegation: None,
            },
        )
        .await
        .expect("stop must succeed");

        assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 1);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Stopped { .. }));
    }

    // ── run_storage_track ─────────────────────────────────────────────

    #[tokio::test]
    async fn storage_track_does_not_clear_ciphertext_after_confirm() {
        // Earlier design cleared ciphertext at end of run_storage_track
        // for "DB space". That breaks the per-entry storage retry path
        // (a partial upload failure can't be replayed without the
        // original bytes — re-encrypting changes the dataHash and
        // diverges from what mint already wrote on chain). Clearing was
        // moved to end of run_phase2; storage track must leave
        // ciphertext intact on the persisted artifacts.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let arts = vec![
            artifact_with_ciphertext(0x10),
            artifact_with_ciphertext(0x20),
        ];
        seed_deployment(
            &t.deployments,
            seal,
            arts.clone(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );

        run_storage_track(&t.ctx, seal, &arts).await.expect("ok");

        // Both upload calls should have fired.
        assert_eq!(t.storage.upload_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            t.deployments
                .update_i_data_artifacts_calls
                .load(Ordering::SeqCst),
            0,
            "storage track must NOT clear ciphertext anymore"
        );
        // Storage stage is Confirmed but the seeded i_data is unchanged
        // (run_storage_track doesn't write new i_data — that was the
        // job of the now-removed clearing call).
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
        for a in &d.i_data {
            assert!(
                !a.ciphertext.is_empty(),
                "ciphertext must remain after storage Confirmed (needed for phase 2)"
            );
        }
    }

    #[tokio::test]
    async fn storage_track_skips_artifacts_with_empty_ciphertext() {
        // Resume case: some entries already uploaded (ciphertext cleared
        // last time). Must NOT re-upload them — wastes 0g storage gas
        // and bumps the user's bill. Skip them silently.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let arts = vec![
            cleared_artifact(0x30),         // already on storage
            artifact_with_ciphertext(0x40), // still pending
        ];
        seed_deployment(
            &t.deployments,
            seal,
            arts.clone(),
            StageStatus::Failed {
                at: Utc::now(),
                reason: "prev".into(),
            },
            StageStatus::NotStarted,
            None,
            None,
        );

        run_storage_track(&t.ctx, seal, &arts).await.expect("ok");

        assert_eq!(
            t.storage.upload_calls.load(Ordering::SeqCst),
            1,
            "must skip the already-uploaded entry"
        );
    }

    #[tokio::test]
    async fn storage_track_upload_failure_marks_failed_and_bails() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        let arts = vec![artifact_with_ciphertext(0x50)];
        seed_deployment(
            &t.deployments,
            seal,
            arts.clone(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        t.storage.upload_fails.store(true, Ordering::SeqCst);

        let err = run_storage_track(&t.ctx, seal, &arts)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("upload"), "got: {err}");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.storage_stage, StageStatus::Failed { .. }));
        assert_eq!(
            t.deployments
                .update_i_data_artifacts_calls
                .load(Ordering::SeqCst),
            0,
            "ciphertext must NOT be cleared on upload failure — needed for retry"
        );
        let events = t.events.events.lock().unwrap();
        let failed = events
            .iter()
            .any(|e| matches!(e, WsEvent::StorageFailed { .. }));
        assert!(failed, "StorageFailed must be emitted");
    }

    #[tokio::test]
    async fn storage_track_all_already_uploaded_still_marks_confirmed() {
        // Edge case: every artifact has empty ciphertext (resume of a
        // deployment where every entry was already uploaded). The track
        // should immediately mark Confirmed without calling upload —
        // and still publish StorageConfirmed.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let arts = vec![cleared_artifact(0x60), cleared_artifact(0x61)];
        seed_deployment(
            &t.deployments,
            seal,
            arts.clone(),
            StageStatus::Failed {
                at: Utc::now(),
                reason: "prev".into(),
            },
            StageStatus::NotStarted,
            None,
            None,
        );

        run_storage_track(&t.ctx, seal, &arts).await.expect("ok");

        assert_eq!(t.storage.upload_calls.load(Ordering::SeqCst), 0);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.storage_stage, StageStatus::Confirmed { .. }));
    }

    // ── public_url (the deposit way) ───────────────────────────────────────────────
    //
    // The bug we're testing for: the `rsplit_once(':')` fallback
    // `unwrap_or((proxy, "80"))` is silently broken if anyone refactors
    // it to `splitn` or `split_once` — those split on the *first* `:`
    // and would wrongly treat the proxy host as containing a port even
    // for IPv6 addresses (no IPv6 in v0 but the form is the same shape).
    // Pin the literal output for both branches.

    #[test]
    fn public_url_with_explicit_port() {
        let url = attestor_shared::agent_card::public_url(
            "sandbox.example:4000",
            None,
            "sbx-abc",
            8080,
            "/result",
        );
        assert_eq!(url, "http://8080-sbx-abc.sandbox.example:4000/result");
    }

    #[test]
    fn public_url_bare_host_is_https() {
        // Bare host (no `:`) = a real domain fronted by TLS → https on 443,
        // no explicit port. (Same rule as agent_card::build_agent_url, which
        // this now delegates to — recreate must produce the same scheme as a
        // fresh mint, else old agents stay http://…:80 after a reset.)
        let url = attestor_shared::agent_card::public_url(
            "example.com",
            None,
            "sbx-xyz",
            8080,
            "/result",
        );
        assert_eq!(url, "https://8080-sbx-xyz.example.com/result");
    }

    #[test]
    fn public_url_empty_path_does_not_add_slash() {
        // The format string just concatenates path verbatim — empty
        // path means the URL ends with the port. Caller is responsible
        // for the leading `/`.
        let url = attestor_shared::agent_card::public_url("h.local:8000", None, "sb1", 9000, "");
        assert_eq!(url, "http://9000-sb1.h.local:8000");
    }

    #[test]
    fn public_url_path_with_query_string() {
        // Path is opaque — anything callers stuff in lands verbatim.
        let url = attestor_shared::agent_card::public_url("h.io:80", None, "s", 1, "/x?y=z");
        assert_eq!(url, "http://1-s.h.io:80/x?y=z");
    }

    // ── read_stub_card ────────────────────────────────────────────────
    #[tokio::test]
    async fn no_card_is_published_for_an_agent_whose_data_is_not_stored() {
        let TestCtx {
            ctx,
            chain,
            deployments: repo,
            ..
        } = make_test_ctx();
        let seal = B256::repeat_byte(0x31);
        let mut d = attestor_shared::mocks::deployment_fixture(seal);
        d.agent_id = Some(U256::from(4u64));
        d.agent_uri = String::new();
        d.mint_stage = StageStatus::Confirmed { at: Utc::now() };
        d.storage_stage = StageStatus::Failed {
            at: Utc::now(),
            reason: "upload[0]: timed out".into(),
        };
        d.i_data = vec![IDataArtifact {
            role: "persona".into(),
            description: "{}".into(),
            storage_root: StorageRoot {
                root_hash: B256::repeat_byte(3),
                indexer: "indexer.example".into(),
                size: 32,
            },
            sealed_key: Bytes::from_static(b"sealed"),
            data_hash: B256::repeat_byte(3),
            ciphertext: Bytes::from_static(b"the only copy"),
        }];
        repo.seed(d);
        run_phase2(&ctx, seal, "Sage", "helper", None)
            .await
            .expect_err("its data is not stored");
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.agent_uri.is_empty());
        assert_eq!(d.i_data[0].ciphertext.as_ref(), b"the only copy");
        assert_eq!(chain.set_uri_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_card_is_never_written_with_the_deposit_providers_address() {
        let mut t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(9u64)),
            Some("sb-card".into()),
        );
        let preview = std::collections::BTreeMap::from([(
            8080u16,
            "https://8080-sb-card.provider.test".to_string(),
        )]);
        let rows = attestor_shared::broker::in_memory_placements();
        attestor_shared::broker::PlacementRepo::record(
            rows.as_ref(),
            &attestor_shared::broker::Placement {
                sandbox_id: "sb-card".into(),
                broker_app_id: "broker-app".into(),
                seal_id: seal,
                payer: Address::ZERO,
                provider_app_id: "provider-app".into(),
                preview_urls: preview,
                hourly_micros: None,
                stopped_hourly_micros: None,
            },
        )
        .await
        .unwrap();
        let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        t.ctx.placements = std::sync::Arc::new(UnreadablePlacement {
            rows,
            fail: fail.clone(),
        });
        run_phase2(&t.ctx, seal, "Sage", "helper", None)
            .await
            .expect_err("the placement could not be read");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(d.agent_uri.is_empty(), "{}", d.agent_uri);
        assert_eq!(t.chain.set_uri_calls.load(Ordering::SeqCst), 0);
        fail.store(false, Ordering::SeqCst);
        run_phase2(&t.ctx, seal, "Sage", "helper", None)
            .await
            .unwrap();
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(t.chain.set_uri_calls.load(Ordering::SeqCst), 1);
        assert!(
            d.agent_card["url"]
                .as_str()
                .unwrap()
                .contains("8080-sb-card.provider.test"),
            "{}",
            d.agent_card
        );
    }

    #[tokio::test]
    async fn a_refreshed_card_is_never_written_with_the_deposit_providers_address() {
        let mut t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(9u64)),
            Some("sb-card".into()),
        );
        t.deployments
            .set_agent_uri_and_card(
                seal,
                String::new(),
                serde_json::json!({"name": "Sage", "description": "helper"}),
            )
            .await
            .unwrap();
        let preview = std::collections::BTreeMap::from([(
            8080u16,
            "https://8080-sb-card.provider.test".to_string(),
        )]);
        let rows = attestor_shared::broker::in_memory_placements();
        attestor_shared::broker::PlacementRepo::record(
            rows.as_ref(),
            &attestor_shared::broker::Placement {
                sandbox_id: "sb-card".into(),
                broker_app_id: "broker-app".into(),
                seal_id: seal,
                payer: Address::ZERO,
                provider_app_id: "provider-app".into(),
                preview_urls: preview,
                hourly_micros: None,
                stopped_hourly_micros: None,
            },
        )
        .await
        .unwrap();
        let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        t.ctx.placements = std::sync::Arc::new(UnreadablePlacement {
            rows,
            fail: fail.clone(),
        });
        refresh_agent_card_url(&t.ctx, seal, "sb-card")
            .await
            .expect_err("the placement could not be read");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            d.agent_uri.is_empty(),
            "no card was uploaded and no setAgentURI was sent: {}",
            d.agent_uri
        );
        assert!(
            !d.agent_card["url"]
                .as_str()
                .unwrap_or_default()
                .contains("provider.test"),
            "{}",
            d.agent_card
        );
        fail.store(false, Ordering::SeqCst);
        refresh_agent_card_url(&t.ctx, seal, "sb-card")
            .await
            .unwrap();
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            d.agent_card["url"]
                .as_str()
                .unwrap()
                .contains("8080-sb-card.provider.test"),
            "{}",
            d.agent_card
        );
    }

    #[test]
    fn read_stub_card_extracts_required_fields() {
        let card = serde_json::json!({
            "name": "Sage",
            "description": "an agent",
            "image": "https://example.com/x.png",
        });
        let (n, d, i) = read_stub_card(&card).unwrap();
        assert_eq!(n, "Sage");
        assert_eq!(d, "an agent");
        assert_eq!(i.as_deref(), Some("https://example.com/x.png"));
    }

    #[test]
    fn read_stub_card_image_optional() {
        let card = serde_json::json!({
            "name": "Sage",
            "description": "an agent",
            "image": null,
        });
        let (_, _, i) = read_stub_card(&card).unwrap();
        assert!(i.is_none(), "null image must become None");
    }

    #[test]
    fn read_stub_card_errors_on_missing_name() {
        let card = serde_json::json!({"description": "x"});
        let err = read_stub_card(&card).unwrap_err().to_string();
        assert!(err.contains("name"), "got: {err}");
    }

    // ── c-health guard in handle_resume_deploy ─────────────────────────
    //
    // Phase 2 reconstruction must NOT run when the container is dead
    // (Failed) or paused (Stopped) — the URL it'd embed in the
    // AgentCard would point at an unreachable sandbox. User has to go
    // through Bring back online (SandboxRecreate) which spawns a fresh
    // container and runs phase 2 itself.

    #[tokio::test]
    async fn resume_deploy_skips_phase2_when_c_failed() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        let art = artifact_with_ciphertext(0x72);
        seed_deployment(
            &t.deployments,
            seal,
            vec![art],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(20u64)),
            Some("sb-1".into()),
        );
        write_stub_card(&t.deployments, seal, "Sage");
        // Manually set container_stage = Failed (sweep flipped or
        // /provision rejected as permanent).
        {
            let mut g = t.deployments.by_seal.lock().unwrap();
            let d = g.get_mut(&seal).unwrap();
            d.container_stage = StageStatus::Failed {
                at: Utc::now(),
                reason: "provision timeout".into(),
            };
        }

        handle_resume_deploy(&t.ctx, seal, Vec::new(), None)
            .await
            .expect("resume must Ok");

        // Critical: setAgentURI must NOT have been called — that would
        // upload the stale URL to chain.
        assert_eq!(
            t.chain.set_uri_calls.load(Ordering::SeqCst),
            0,
            "phase 2 must be skipped when c=Failed"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(d.agent_uri.is_empty(), "agent_uri must remain empty");
        // Ciphertext also must remain — recreate flow needs it.
        assert!(
            d.i_data.iter().all(|a| !a.ciphertext.is_empty()),
            "ciphertext must NOT be cleared (phase 2 didn't run)"
        );
    }

    #[tokio::test]
    async fn resume_deploy_skips_phase2_when_c_stopped() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        let art = artifact_with_ciphertext(0x73);
        seed_deployment(
            &t.deployments,
            seal,
            vec![art],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(21u64)),
            Some("sb-2".into()),
        );
        write_stub_card(&t.deployments, seal, "Sage");
        {
            let mut g = t.deployments.by_seal.lock().unwrap();
            let d = g.get_mut(&seal).unwrap();
            d.container_stage = StageStatus::Stopped {
                at: Utc::now(),
                reason: "user_stop".into(),
            };
        }

        handle_resume_deploy(&t.ctx, seal, Vec::new(), None)
            .await
            .expect("resume must Ok");
        assert_eq!(t.chain.set_uri_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn resume_deploy_creates_sandbox_when_minted_but_never_started() {
        // The "Bring online" case: storage + mint Confirmed, but the
        // container never came up — container_stage NotStarted and NO
        // sandbox_id (a deploy interrupted after mint, or a post-transfer
        // Layer-2 teardown that reset the container track). /retry carries
        // a create envelope; resume must escalate to SandboxRecreate and
        // spawn a fresh sandbox. Before the fix this silently no-op'd
        // (the phase-2 block requires sandbox_id.is_some()), which is what
        // made "Bring online" do nothing.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let art = artifact_with_ciphertext(0x75);
        seed_deployment(
            &t.deployments,
            seal,
            vec![art],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(42u64)),
            None, // no sandbox — container never started
        );
        write_stub_card(&t.deployments, seal, "Sage");
        let new_id = "sb-fresh-online";
        let _ = std::mem::replace(
            &mut *t.sandbox.create_id.lock().unwrap(),
            new_id.to_string(),
        );

        handle_resume_deploy(&t.ctx, seal, Vec::new(), Some(dummy_envelope("create")))
            .await
            .expect("resume must Ok");

        // A fresh sandbox was created (not start), and no orphan delete
        // fired (there was no prior sandbox to reap).
        assert_eq!(
            t.sandbox.create_calls.load(Ordering::SeqCst),
            1,
            "expected exactly one sandbox.create"
        );
        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            0,
            "no orphan to delete when sandbox_id was None"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some(new_id));
        assert!(
            matches!(d.container_stage, StageStatus::Submitted { .. }),
            "container stage must be Submitted after recreate"
        );
    }

    // LEGACY(framework-migration): a retry that creates a fresh container for
    // an agent recorded on a retired framework records 0g-harness, which that
    // container runs and converts the agent to.
    #[tokio::test]
    async fn resume_create_records_0g_harness_for_a_retired_framework() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            vec![artifact_with_ciphertext(0x76)],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(43u64)),
            None,
        );
        write_stub_card(&t.deployments, seal, "Sage");
        t.deployments
            .set_framework(seal, "openclaw".into())
            .await
            .unwrap();
        handle_resume_deploy(&t.ctx, seal, Vec::new(), Some(dummy_envelope("create")))
            .await
            .expect("resume must Ok");
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.framework.as_deref(), Some("0g-harness"));
    }

    // ── handle_sandbox_recreate phase-2 fallback ──────────────────────

    #[tokio::test]
    async fn recreate_retries_current_settings_with_fresh_credentials() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(31u64)),
            Some("sb-old".into()),
        );
        {
            let mut g = t.deployments.by_seal.lock().unwrap();
            let d = g.get_mut(&seal).unwrap();
            d.agent_uri = "http://oss.example/card.json".into();
            d.agent_card = serde_json::json!({"name":"Sage","url":"http://old"});
        }
        let previous = serde_json::json!({"provider":"0g-compute","model":"old"});
        let current = serde_json::json!({"provider":"partner","model":"new"});
        t.deployments
            .set_settings(seal, previous.clone(), 0)
            .await
            .unwrap();
        t.deployments
            .note_settings_attempt(
                seal,
                t.deployments
                    .get(seal)
                    .await
                    .unwrap()
                    .unwrap()
                    .settings_version,
                t.deployments
                    .boot_authorization(seal)
                    .await
                    .unwrap()
                    .map(|a| a.generation),
                None,
            )
            .await
            .unwrap();
        t.deployments
            .promote_settings_last_good(seal)
            .await
            .unwrap();
        t.deployments
            .set_settings(seal, current.clone(), 1)
            .await
            .unwrap();
        t.deployments
            .note_settings_attempt(
                seal,
                t.deployments
                    .get(seal)
                    .await
                    .unwrap()
                    .unwrap()
                    .settings_version,
                t.deployments
                    .boot_authorization(seal)
                    .await
                    .unwrap()
                    .map(|a| a.generation),
                None,
            )
            .await
            .unwrap();
        t.deployments
            .note_settings_attempt(
                seal,
                t.deployments
                    .get(seal)
                    .await
                    .unwrap()
                    .unwrap()
                    .settings_version,
                t.deployments
                    .boot_authorization(seal)
                    .await
                    .unwrap()
                    .map(|a| a.generation),
                None,
            )
            .await
            .unwrap();

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .unwrap();
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.settings_attempts, 0);
        assert_eq!(d.settings_version, 2);
        assert_eq!(d.settings_confirmed_version, 1);
        assert_eq!(d.settings.as_ref(), Some(&current));
        assert_eq!(d.settings_last_good.as_ref(), Some(&previous));

        // A concurrent write owns its own retry budget; stale versions cannot reset it.
        t.deployments.set_settings(seal, current, 2).await.unwrap();
        t.deployments
            .note_settings_attempt(
                seal,
                t.deployments
                    .get(seal)
                    .await
                    .unwrap()
                    .unwrap()
                    .settings_version,
                t.deployments
                    .boot_authorization(seal)
                    .await
                    .unwrap()
                    .map(|a| a.generation),
                None,
            )
            .await
            .unwrap();
        assert!(!t.deployments.retry_settings(seal, 2).await.unwrap());
        assert_eq!(
            t.deployments
                .get(seal)
                .await
                .unwrap()
                .unwrap()
                .settings_attempts,
            1
        );
    }

    #[tokio::test]
    async fn recreate_runs_full_phase2_when_agent_uri_empty() {
        // Failed initial deploy left s+m Confirmed but phase 2 never
        // ran (agent_uri empty). User clicks Bring back online → new
        // sandbox spawned → recreate must drive phase 2 to completion
        // using the new sandbox_id, otherwise the agent never lands
        // on chain at all.
        let t = make_test_ctx();
        let seal = dummy_seal();
        let art = artifact_with_ciphertext(0x74);
        seed_deployment(
            &t.deployments,
            seal,
            vec![art],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(30u64)),
            Some("sb-old".into()),
        );
        write_stub_card(&t.deployments, seal, "Sage");
        // agent_uri stays empty — phase 2 was never run.

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate must succeed");

        // sandbox_id replaced + admin_delete on old.
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 1);
        // Phase 2 actually ran — setAgentURI exactly once + agent_uri populated.
        assert_eq!(
            t.chain.set_uri_calls.load(Ordering::SeqCst),
            1,
            "phase 2 must run during recreate when agent_uri was empty"
        );
        assert!(!d.agent_uri.is_empty());
        // Ciphertext cleared by phase 2's tail.
        assert!(d.i_data.iter().all(|a| a.ciphertext.is_empty()));
    }

    #[tokio::test]
    async fn a_replaced_sandbox_that_cannot_be_deleted_yet_is_queued_and_deleted_later() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            vec![artifact_with_ciphertext(0x75)],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(31u64)),
            Some("sb-old".into()),
        );
        write_stub_card(&t.deployments, seal, "Sage");
        t.sandbox.admin_delete_fail_times.store(2, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(409);
        *t.sandbox.fail_msg.lock().unwrap() = Some("Sandbox state change in progress".into());

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate must succeed");
        let queued = || async { t.deployments.pending_operator_teardowns().await.unwrap() };
        assert_eq!(queued().await, vec![(seal, "sb-old".to_string())]);
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 0);
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 1);

        assert_eq!(queued().await, Vec::new());
        assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            t.sandbox.last_admin_delete_id.lock().unwrap().as_deref(),
            Some("sb-old")
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
    }

    async fn reset_of_an_agent_that_saves_at_its_end() -> TestCtx {
        let t = make_test_ctx();
        seed_deployment(
            &t.deployments,
            dummy_seal(),
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(33u64)),
            Some("sb-old".into()),
        );
        t.sandbox.stops_slowly.store(true, Ordering::SeqCst);
        handle_sandbox_recreate(&t.ctx, dummy_seal(), dummy_envelope("create"))
            .await
            .expect("the reset does not wait for the old sandbox");
        t
    }

    async fn deletes_after(t: &TestCtx, secs: u64) -> u64 {
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        t.sandbox.admin_delete_calls.load(Ordering::SeqCst)
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_sandbox_is_deleted_once_it_has_stopped_and_not_before() {
        let t = reset_of_an_agent_that_saves_at_its_end().await;
        assert_eq!(deletes_after(&t, 9).await, 0, "it may still save");
        assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 0, "the sweep waits for it too");
        assert_eq!(deletes_after(&t, 0).await, 0);
        t.sandbox.stopped.lock().unwrap().insert("sb-old".into());
        assert_eq!(deletes_after(&t, 2).await, 1, "nobody has to come by for it");
        assert_eq!(t.deployments.pending_operator_teardowns().await.unwrap(), Vec::new());
        assert_eq!(deletes_after(&t, 60).await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_sandbox_that_does_not_stop_is_waited_for_twenty_seconds() {
        for is_silent in [false, true] {
            let t = reset_of_an_agent_that_saves_at_its_end().await;
            t.sandbox.get_sandbox_fails.store(is_silent, Ordering::SeqCst);
            assert_eq!(deletes_after(&t, 18).await, 0, "silent: {is_silent}");
            assert_eq!(deletes_after(&t, 4).await, 1, "silent: {is_silent}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_sandbox_that_is_still_stopping_is_waited_for_and_one_at_rest_is_not() {
        for (state, deletes) in [("stopping", 0), ("stopped", 1), ("archiving", 1), ("archived", 1), ("error", 1)] {
            let t = make_test_ctx();
            seed_deployment(
                &t.deployments,
                dummy_seal(),
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(34u64)),
                Some("sb-old".into()),
            );
            *t.sandbox.sandbox_state.lock().unwrap() = Some(state.into());
            handle_sandbox_recreate(&t.ctx, dummy_seal(), dummy_envelope("create"))
                .await
                .unwrap();
            assert_eq!(t.sandbox.app_stop_calls.load(Ordering::SeqCst), 0, "{state}");
            assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), deletes, "{state}");
            assert_eq!(deletes_after(&t, 22).await, 1, "{state}");
        }
    }

    #[tokio::test]
    async fn recreate_only_refreshes_url_when_agent_uri_set() {
        // Phase 2 already on chain — recreate just rewrites the OSS
        // card with the new sandbox_id. Must NOT call setAgentURI again
        // (would burn gas for the same on-chain state).
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(31u64)),
            Some("sb-old".into()),
        );
        // Pre-set agent_uri + a non-empty agent_card (refresh path needs both).
        {
            let mut g = t.deployments.by_seal.lock().unwrap();
            let d = g.get_mut(&seal).unwrap();
            d.agent_uri = "http://oss.example/card.json".into();
            d.agent_card = serde_json::json!({"name": "Sage", "url": "http://old"});
        }

        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .expect("recreate must succeed");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.sandbox_id.as_deref(), Some("mock-id"));
        // No setAgentURI call — tokenURI on chain unchanged.
        assert_eq!(
            t.chain.set_uri_calls.load(Ordering::SeqCst),
            0,
            "refresh path must NOT re-write tokenURI"
        );
    }

    // ── Reaped jobs ───────────────────────────────────────────────────

    fn reaped(kind: &str, seal_id: SealId, cause: ReapCause) -> ReapedJob {
        ReapedJob {
            id: attestor_shared::JobId::new_v4(),
            taken_at: None,
            kind: Some(kind.into()),
            seal_id: Some(seal_id),
            cause,
            followed: false,
        }
    }

    fn reaped_followed(kind: &str, seal_id: SealId) -> ReapedJob {
        ReapedJob {
            followed: true,
            taken_at: None,
            ..reaped(kind, seal_id, ReapCause::Expired)
        }
    }

    #[tokio::test]
    async fn abandoned_deploy_fails_its_tracks_and_ends_the_container() {
        let repo = InMemoryDeploymentRepo::new();
        let events = InMemoryEventBus::new();
        let seal = B256::repeat_byte(0x31);
        let submitted = StageStatus::Submitted {
            tx_hash: None,
            at: Utc::now(),
        };
        seed_deployment(
            &repo,
            seal,
            vec![],
            submitted.clone(),
            StageStatus::NotStarted,
            None,
            None,
        );
        repo.by_seal
            .lock()
            .unwrap()
            .get_mut(&seal)
            .unwrap()
            .container_stage = submitted;

        settle_reaped_job(&repo, &events, reaped("deploy", seal, ReapCause::Abandoned)).await;

        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.storage_stage.is_failed() && d.mint_stage.is_failed());
        assert!(matches!(d.container_stage, StageStatus::NotStarted));
        assert_eq!(d.provision_deadline, None);
        assert_eq!(d.phase, DeploymentPhase::Failed);
        assert!(matches!(
            events.events.lock().unwrap().as_slice(),
            [WsEvent::StorageFailed { .. }, WsEvent::MintFailed { .. }]
        ));
    }

    #[tokio::test]
    async fn reaping_never_touches_a_submitted_mint_and_an_expired_job_only_warns() {
        let repo = InMemoryDeploymentRepo::new();
        let events = InMemoryEventBus::new();
        let seal = B256::repeat_byte(0x32);
        let mint = StageStatus::Submitted {
            tx_hash: Some(B256::repeat_byte(0x01)),
            at: Utc::now(),
        };
        seed_deployment(
            &repo,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            mint,
            None,
            None,
        );
        let before = repo.get(seal).await.unwrap().unwrap();

        settle_reaped_job(
            &repo,
            &events,
            reaped("resume_deploy", seal, ReapCause::Abandoned),
        )
        .await;
        settle_reaped_job(
            &repo,
            &events,
            reaped("sandbox_start", seal, ReapCause::Expired),
        )
        .await;
        settle_reaped_job(
            &repo,
            &events,
            ReapedJob {
                seal_id: None,
                ..reaped("deploy", seal, ReapCause::Abandoned)
            },
        )
        .await;

        let after = repo.get(seal).await.unwrap().unwrap();
        assert!(matches!(after.storage_stage, StageStatus::Confirmed { .. }));
        assert!(matches!(
            after.mint_stage,
            StageStatus::Submitted {
                tx_hash: Some(_),
                ..
            }
        ));
        assert_eq!(after.phase, before.phase);
        assert!(after.provision_deadline.is_none());
        assert!(matches!(
            events.events.lock().unwrap().as_slice(),
            [WsEvent::ContainerWarning { .. }]
        ));
    }

    #[tokio::test]
    async fn a_dropped_lifecycle_request_writes_the_row_and_publishes() {
        for (kind, verb) in [
            ("sandbox_start", "start"),
            ("sandbox_stop", "stop"),
            ("sandbox_recreate", "reset"),
        ] {
            let repo = InMemoryDeploymentRepo::new();
            let events = InMemoryEventBus::new();
            let seal = B256::repeat_byte(0x41);
            seed_deployment(
                &repo,
                seal,
                vec![],
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::NotStarted,
                Some(U256::from(18u64)),
                Some("sb".into()),
            );
            assert!(
                settle_reaped_job(&repo, &events, reaped(kind, seal, ReapCause::Expired))
                    .await,
                "{kind}"
            );
            let d = repo.get(seal).await.unwrap().unwrap();
            let words =
                format!("{verb} refused: the request ran out before its turn came; sign it again");
            assert_eq!(
                d.last_provision_error.as_deref(),
                Some(words.as_str()),
                "{kind}"
            );
            assert!(
                matches!(
                    events.events.lock().unwrap().as_slice(),
                    [WsEvent::ContainerWarning { reason, .. }] if *reason == words
                ),
                "{kind}: {:?}",
                events.events.lock().unwrap()
            );
        }
    }

    #[tokio::test]
    async fn a_dropped_request_behind_a_later_job_of_its_agent_stays_silent() {
        let repo = InMemoryDeploymentRepo::new();
        let events = InMemoryEventBus::new();
        let seal = B256::repeat_byte(0x42);
        seed_deployment(
            &repo,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::NotStarted,
            Some(U256::from(18u64)),
            Some("sb".into()),
        );
        assert!(
            settle_reaped_job(&repo, &events, reaped_followed("sandbox_stop", seal)).await
        );
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.last_provision_error, None);
        assert!(events.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_abandoned_stop_tells_and_other_lifecycle_kinds_settle_as_before() {
        for (kind, tells) in [("sandbox_stop", true), ("sandbox_start", true), ("sandbox_recreate", false)] {
            let repo = InMemoryDeploymentRepo::new();
            let events = InMemoryEventBus::new();
            let seal = B256::repeat_byte(0x43);
            seed_deployment(
                &repo,
                seal,
                vec![],
                StageStatus::NotStarted,
                StageStatus::NotStarted,
                Some(U256::from(18u64)),
                Some("sb".into()),
            );
            assert!(
                settle_reaped_job(&repo, &events, reaped(kind, seal, ReapCause::Abandoned))
                    .await,
                "{kind}"
            );
            let d = repo.get(seal).await.unwrap().unwrap();
            if tells {
                let words = match kind {
                    "sandbox_start" => "start refused: the attestor was restarted while it was at it; sign it again",
                    _ => "stop refused: the attestor was restarted while it was at it; sign it again",
                };
                assert_eq!(d.last_provision_error.as_deref(), Some(words));
            } else {
                assert_eq!(
                    d.last_provision_error, None,
                    "a reset with an open stage settles it as before: {kind}"
                );
            }
        }
    }

    #[tokio::test]
    async fn an_abandoned_stop_behind_a_later_job_of_its_agent_stays_silent() {
        let repo = InMemoryDeploymentRepo::new();
        let events = InMemoryEventBus::new();
        let seal = B256::repeat_byte(0x43);
        seed_deployment(
            &repo,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(18u64)),
            Some("sb".into()),
        );
        let mut job = reaped("sandbox_stop", seal, ReapCause::Abandoned);
        job.followed = true;
        assert!(settle_reaped_job(&repo, &events, job).await);
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.last_provision_error, None);
        assert!(events.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_dropped_request_whose_row_cannot_be_written_is_settled_again() {
        let queue = attestor_shared::mocks::InMemoryJobQueue::new();
        let repo = InMemoryDeploymentRepo::new();
        let events = InMemoryEventBus::new();
        let seal = B256::repeat_byte(0x44);
        seed_deployment(
            &repo,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::NotStarted,
            Some(U256::from(18u64)),
            Some("sb".into()),
        );
        let job = reaped("sandbox_stop", seal, ReapCause::Expired);
        queue.reapable.lock().unwrap().push(job.clone());
        repo.fail_record_provision_error
            .store(true, Ordering::SeqCst);
        reap_and_settle(&queue, &repo, &events, 300).await;
        assert!(
            queue.reap_settled.lock().unwrap().is_empty(),
            "a failed row write must not be recorded as settled"
        );
        repo.fail_record_provision_error
            .store(false, Ordering::SeqCst);
        reap_and_settle(&queue, &repo, &events, 300).await;
        assert_eq!(queue.reap_settled.lock().unwrap().as_slice(), &[job.id]);
    }

    #[tokio::test]
    async fn a_stop_of_another_sandbox_tells_the_row() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(18u64)),
            Some("sb".into()),
        );
        let err = run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", "sb-other"),
                delegation: None,
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("current sandbox"), "{err}");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_error.as_deref(),
            Some(
                format!(
                    "stop refused: {}",
                    attestor_shared::sandbox::NOT_CURRENT_SANDBOX
                )
                .as_str()
            )
        );
    }

    #[tokio::test]
    async fn a_start_of_another_sandbox_tells_the_row() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(18u64)),
            Some("sb".into()),
        );
        set_provider_state(&t, Some("stopped"), Some("stopped"));
        let err = run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("start", "sb-other"),
                delegation: None,
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("current sandbox"), "{err}");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_error.as_deref(),
            Some(
                format!(
                    "start refused: {}",
                    attestor_shared::sandbox::NOT_CURRENT_SANDBOX
                )
                .as_str()
            )
        );
    }

    #[tokio::test]
    async fn a_recreate_that_cannot_stop_the_old_sandbox_writes_the_row() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(18u64)),
            Some("sb-old".into()),
        );
        t.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
            .await
            .unwrap_err();
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            d.last_provision_error
                .as_deref()
                .is_some_and(|it| it.starts_with("reset refused: ")),
            "the row must say why the reset did nothing: {:?}",
            d.last_provision_error
        );
    }

    #[tokio::test]
    async fn a_request_that_arrived_twice_writes_nothing_in_the_row() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::NotStarted,
            Some(U256::from(18u64)),
            Some("sb".into()),
        );
        *t.sandbox.fail_msg.lock().unwrap() =
            Some("the signed request was used already; sign again".into());
        *t.sandbox.fail_status.lock().unwrap() = Some(400);
        t.sandbox.stop_fails.store(true, Ordering::SeqCst);
        let err = run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", "sb"),
                delegation: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("used already"),
            "{err}"
        );
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_error, None,
            "the first of the two copies tells; this one says nothing"
        );
    }

    #[tokio::test]
    async fn the_same_reset_twice_tells_once() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(18u64)),
            Some("sb-old".into()),
        );
        let broker = attestor_shared::broker_mocks::MockBroker::new();
        let spent = attestor_shared::sandbox_ways::InMemorySpentEnvelopes::new();
        let ways = Arc::new(
            attestor_shared::sandbox_ways::SandboxWays::new(
                t.sandbox.clone(),
                Some((
                    attestor_shared::broker_mocks::BROKER_APP.to_string(),
                    attestor_shared::broker_mocks::account_way(
                        broker.clone(),
                        attestor_shared::broker_mocks::MockProviders::new(),
                    ),
                )),
                t.ctx.placements.clone(),
                spent.clone(),
            ),
        );
        let now = chrono::Utc::now().timestamp();
        <attestor_shared::sandbox_ways::InMemorySpentEnvelopes as attestor_shared::sandbox_ways::SpentEnvelopes>::spend(
            &*spent, Address::ZERO, "42", now + 180,
        )
        .await
        .unwrap();
        let canonical = serde_json::json!({
            "action": "create",
            "expires_at": now + 180,
            "nonce": "42",
            "payload": {"snapshot": "stub", "max_hourly_micros": 20000},
            "provider": format!("{:#x}", attestor_shared::broker_mocks::BROKER_SIGNER),
            "resource_id": "",
        });
        let envelope = SandboxEnvelope {
            wallet_address: Address::ZERO,
            signed_message_b64: B64.encode(serde_json::to_vec(&canonical).unwrap()),
            wallet_signature: Bytes::new(),
        };
        let ctx = Ctx {
            ways: ways.clone(),
            sandbox: ways.clone(),
            ..t.ctx.clone()
        };
        let err = handle_sandbox_recreate(&ctx, seal, envelope).await.unwrap_err();
        assert!(err.to_string().contains("used already"), "{err}");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::NotStarted),
            "the second copy changes no stage: {:?}",
            d.container_stage
        );
        assert_eq!(
            d.last_provision_error, None,
            "the first of the two tells; the second copy writes nothing"
        );
        assert_eq!(t.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
        assert!(t
            .events
            .events
            .lock()
            .unwrap()
            .iter()
            .all(|event| !matches!(event, WsEvent::ContainerWarning { reason, .. } if reason.contains("was not reset"))));
    }

    #[tokio::test]
    async fn a_stop_signed_by_a_former_signer_writes_nothing_in_the_row() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            vec![],
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::NotStarted,
            None,
            Some("sb".into()),
        );
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("stop", "sb"),
                delegation: None,
            },
        )
        .await
        .unwrap_err();
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_error, None,
            "the row belongs to somebody else now; nothing of this stop"
        );
    }

    #[tokio::test]
    async fn a_reaped_job_whose_settlement_fails_is_settled_by_a_later_sweep() {
        let queue = attestor_shared::mocks::InMemoryJobQueue::new();
        let repo = InMemoryDeploymentRepo::new();
        let events = InMemoryEventBus::new();
        let seal = B256::repeat_byte(0x33);
        seed_deployment(
            &repo,
            seal,
            vec![],
            StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
            StageStatus::NotStarted,
            None,
            None,
        );
        let job = reaped("deploy", seal, ReapCause::Abandoned);
        queue.reapable.lock().unwrap().push(job.clone());

        repo.fail_resolve_abandoned_stages
            .store(true, Ordering::SeqCst);
        reap_and_settle(&queue, &repo, &events, 300).await;
        assert!(queue.reap_settled.lock().unwrap().is_empty());
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.storage_stage, StageStatus::Submitted { .. }));
        assert!(events.events.lock().unwrap().is_empty());

        repo.fail_resolve_abandoned_stages
            .store(false, Ordering::SeqCst);
        reap_and_settle(&queue, &repo, &events, 300).await;
        assert_eq!(queue.reap_settled.lock().unwrap().as_slice(), &[job.id]);
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.storage_stage.is_failed() && d.mint_stage.is_failed());

        // Settled once: later sweeps neither return it nor repeat events.
        reap_and_settle(&queue, &repo, &events, 300).await;
        assert_eq!(queue.reap_settled.lock().unwrap().len(), 1);
        assert!(matches!(
            events.events.lock().unwrap().as_slice(),
            [WsEvent::StorageFailed { .. }, WsEvent::MintFailed { .. }]
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_job_heartbeats_and_stops_once_reaped() {
        let queue = Arc::new(attestor_shared::mocks::InMemoryJobQueue::new());
        let every = std::time::Duration::from_secs(30);

        let out = run_heartbeating(queue.clone(), JobId::new_v4(), every, async {
            tokio::time::sleep(std::time::Duration::from_secs(95)).await;
            Ok(())
        })
        .await;
        assert!(matches!(out, Some(Ok(()))));
        assert_eq!(queue.heartbeats.load(Ordering::SeqCst), 3);

        // The next beat finds the job reaped: the job stops there and
        // never reaches its later steps.
        queue.heartbeat_lost.store(true, Ordering::SeqCst);
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let out = run_heartbeating(queue.clone(), JobId::new_v4(), every, {
            let finished = finished.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                finished.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .await;
        assert!(out.is_none());
        assert_eq!(queue.heartbeats.load(Ordering::SeqCst), 4);
        assert!(!finished.load(Ordering::SeqCst));
    }


    #[tokio::test]
    async fn expired_provision_candidates_only_target_submitted_with_expired_deadline() {
        // Mixed bag in repo:
        //  - submitted + expired deadline → flipped
        //  - submitted + future deadline  → not flipped
        //  - submitted + null deadline    → not flipped
        //  - confirmed + expired deadline → not flipped (already past Submitted)
        let t = make_test_ctx();
        let now = Utc::now();
        let past = now - chrono::Duration::minutes(1);
        let future = now + chrono::Duration::minutes(5);

        let make = |byte: u8, c: StageStatus, deadline: Option<chrono::DateTime<chrono::Utc>>| {
            seed_deployment(
                &t.deployments,
                B256::repeat_byte(byte),
                Vec::new(),
                StageStatus::Confirmed { at: now },
                StageStatus::Confirmed { at: now },
                Some(U256::from(byte as u64)),
                Some(format!("sb-{byte:02x}")),
            );
            // Patch fields the seed helper doesn't expose.
            let mut g = t.deployments.by_seal.lock().unwrap();
            let d = g.get_mut(&B256::repeat_byte(byte)).unwrap();
            d.container_stage = c;
            d.provision_deadline = deadline;
        };
        make(
            0x01,
            StageStatus::Submitted {
                tx_hash: None,
                at: now,
            },
            Some(past),
        );
        make(
            0x02,
            StageStatus::Submitted {
                tx_hash: None,
                at: now,
            },
            Some(future),
        );
        make(
            0x03,
            StageStatus::Submitted {
                tx_hash: None,
                at: now,
            },
            None,
        );
        make(0x04, StageStatus::Confirmed { at: now }, Some(past));

        let expired = t
            .deployments
            .expired_provision_candidates(now)
            .await
            .unwrap();
        assert_eq!(
            expired.len(),
            1,
            "only the past-deadline Submitted is a deadline candidate"
        );
        assert_eq!(expired[0].seal_id, B256::repeat_byte(0x01));
        assert!(t
            .deployments
            .set_provision_stage_if(
                B256::repeat_byte(0x01),
                "sb-01",
                now,
                StageStatus::Failed {
                    at: now,
                    reason: "test timeout".into(),
                },
            )
            .await
            .unwrap());

        let d = t
            .deployments
            .get(B256::repeat_byte(0x01))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(d.container_stage, StageStatus::Failed { .. }));
        assert!(
            d.provision_deadline.is_none(),
            "the spent deadline is cleared, so a later Submitted cannot match it"
        );
        // Moving back to Submitted (a recreate before its new deadline is
        // written) must not be flipped by the next tick.
        t.deployments
            .set_container_stage(
                B256::repeat_byte(0x01),
                StageStatus::Submitted {
                    tx_hash: None,
                    at: now,
                },
            )
            .await
            .unwrap();
        assert!(!t
            .deployments
            .expired_provision_candidates(now + chrono::Duration::minutes(1))
            .await
            .unwrap()
            .iter()
            .any(|c| c.seal_id == B256::repeat_byte(0x01)));
        // Sanity: the others are untouched.
        let d2 = t
            .deployments
            .get(B256::repeat_byte(0x02))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(d2.container_stage, StageStatus::Submitted { .. }));
        let d4 = t
            .deployments
            .get(B256::repeat_byte(0x04))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(d4.container_stage, StageStatus::Confirmed { .. }));
        // An expired deadline left beside another stage (as releases before
        // 0.4 left it on a failed boot) is not inherited by the next start
        // or create, so it cannot fail that boot while its sandbox is still
        // being created.
        t.deployments
            .set_container_stage(
                B256::repeat_byte(0x04),
                StageStatus::Submitted {
                    tx_hash: None,
                    at: now,
                },
            )
            .await
            .unwrap();
        assert!(!t
            .deployments
            .expired_provision_candidates(now + chrono::Duration::minutes(1))
            .await
            .unwrap()
            .iter()
            .any(|c| c.seal_id == B256::repeat_byte(0x04)));
    }

    #[tokio::test]
    async fn record_provision_error_marks_failed_when_flag_true() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(40u64)),
            Some("sb-x".into()),
        );

        t.deployments
            .record_provision_error(seal, "image_hash not in whitelist".into(), true, None)
            .await
            .unwrap();

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(
            d.last_provision_error.as_deref(),
            Some("image_hash not in whitelist")
        );
        assert!(d.last_provision_error_at.is_some());
        assert!(matches!(d.container_stage, StageStatus::Failed { .. }));
    }

    #[tokio::test]
    async fn record_provision_error_no_stage_change_when_flag_false() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(41u64)),
            Some("sb-y".into()),
        );

        t.deployments
            .record_provision_error(seal, "stale attestation".into(), false, None)
            .await
            .unwrap();

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert_eq!(d.last_provision_error.as_deref(), Some("stale attestation"));
        // container_stage unchanged — was Submitted (default seed) or
        // whatever; specifically must NOT be Failed for transient error.
        assert!(
            !matches!(d.container_stage, StageStatus::Failed { .. }),
            "transient provision error must NOT flip Failed"
        );
    }

    // ── Provision deadline written by run_container_track ────────────
    //
    // Driving handle_deploy end-to-end is too much fixture; instead we
    // exercise run_container_track directly and assert the deadline
    // landed in the row.
    #[tokio::test]
    async fn container_track_writes_provision_deadline_on_success() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::NotStarted,
            StageStatus::NotStarted,
            None,
            None,
        );
        // This is a pre-mint owner create: the authenticated signer must be
        // the deployment's recorded owner during the completion recheck too.
        t.deployments
            .by_seal
            .lock()
            .unwrap()
            .get_mut(&seal)
            .unwrap()
            .owner = dummy_envelope("create").wallet_address;
        run_container_track(&t.ctx, seal, &dummy_envelope("create"))
            .await
            .expect("ok");

        let d = t.deployments.get(seal).await.unwrap().unwrap();
        let deadline = d.provision_deadline.expect("deadline must be set");
        let elapsed = (deadline - Utc::now()).num_seconds();
        // PROVISION_TIMEOUT = 5min; allow ±1min for execution.
        assert!(
            (240..=360).contains(&elapsed),
            "deadline ~5min in future (got {elapsed}s)"
        );
    }
    #[tokio::test]
    async fn queued_previous_owner_cannot_reauthorize_or_stop_after_transfer() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(103)),
            Some("sandbox".into()),
        );
        let mut env = dummy_envelope("create");
        env.wallet_address = Address::repeat_byte(0x99);
        let mut named = dummy_envelope_for("stop", "sandbox");
        named.wallet_address = env.wallet_address;
        assert!(run(
            &t.ctx,
            JobPayload::SandboxRecreate {
                seal_id: seal,
                sandbox_envelope: env.clone()
            }
        )
        .await
        .is_err());
        assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 0);
        assert!(t
            .deployments
            .boot_authorization(seal)
            .await
            .unwrap()
            .is_none());
        assert!(run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: named.clone(),
                delegation: None,
            }
        )
        .await
        .is_err());
        assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 0);
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "stop".into(),
                },
            )
            .await
            .unwrap();
        assert!(run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: named,
                delegation: None,
            }
        )
        .await
        .is_err());
        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn create_failure_retires_ticket_but_persistence_outage_preserves_the_paid_result() {
        for fail_create in [true, false] {
            let t = make_test_ctx();
            let seal = dummy_seal();
            seed_deployment(
                &t.deployments,
                seal,
                Vec::new(),
                StageStatus::Confirmed { at: Utc::now() },
                StageStatus::Confirmed { at: Utc::now() },
                Some(U256::from(103)),
                Some("old-sandbox".into()),
            );
            t.sandbox.create_fails.store(fail_create, Ordering::SeqCst);
            t.deployments
                .fail_set_sandbox_id
                .store(!fail_create, Ordering::SeqCst);
            assert!(
                handle_sandbox_recreate(&t.ctx, seal, dummy_envelope("create"))
                    .await
                    .is_err()
            );
            let auth = t
                .deployments
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(auth.enabled, !fail_create);
            assert!(!t
                .deployments
                .status_bindings
                .lock()
                .unwrap()
                .contains_key(&seal));
            let stage = t
                .deployments
                .get(seal)
                .await
                .unwrap()
                .unwrap()
                .container_stage;
            if fail_create {
                assert!(matches!(stage, StageStatus::Failed { .. }));
                assert!(t.ctx.runtime_creates.pending().await.unwrap().is_empty());
            } else {
                assert!(matches!(stage, StageStatus::Submitted { .. }));
                assert_eq!(t.ctx.runtime_creates.pending().await.unwrap().len(), 1);
            }
            let tickets = t.sandbox.boot_tickets.lock().unwrap();
            assert_eq!(tickets.len(), 1);
            assert_eq!(
                auth.ticket_hash,
                attestor_shared::auth::status::binding_hash(&tickets[0])
            );
            drop(tickets);
            assert_eq!(t.sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
            if !fail_create {
                t.deployments
                    .fail_set_sandbox_id
                    .store(false, Ordering::SeqCst);
                assert_eq!(recover_created_runtimes(&t.ctx).await.unwrap(), 1);
                assert_eq!(t.sandbox.create_calls.load(Ordering::SeqCst), 1);
                assert_eq!(reap_operator_teardowns(&t.ctx).await.unwrap(), 1);
                assert_eq!(
                    t.sandbox.last_admin_delete_id.lock().unwrap().as_deref(),
                    Some("old-sandbox")
                );
                assert!(t.ctx.runtime_creates.pending().await.unwrap().is_empty());
            }
        }
    }
    #[tokio::test]
    async fn delayed_teardown_only_deletes_its_captured_container() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(103)),
            Some("old".into()),
        );
        let generation = t
            .deployments
            .prepare_status_boot(seal, Some([9; 32]), Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        // Cleanup during a pending authorized create must not revoke it.
        run(
            &t.ctx,
            JobPayload::SandboxTeardown {
                seal_id: seal,
                expected_sandbox_id: Some("old".into()),
            },
        )
        .await
        .unwrap();
        assert!(
            t.deployments
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        t.deployments
            .set_sandbox_id(seal, "new".into(), None)
            .await
            .unwrap();
        run(
            &t.ctx,
            JobPayload::SandboxTeardown {
                seal_id: seal,
                expected_sandbox_id: Some("old".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            t.sandbox.last_admin_delete_id.lock().unwrap().as_deref(),
            Some("old")
        );
        assert_eq!(
            t.deployments
                .get(seal)
                .await
                .unwrap()
                .unwrap()
                .sandbox_id
                .as_deref(),
            Some("new")
        );
        assert_eq!(
            t.deployments
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .generation,
            generation
        );
        let count = t.sandbox.admin_delete_calls.load(Ordering::SeqCst);
        run(
            &t.ctx,
            JobPayload::SandboxTeardown {
                seal_id: seal,
                expected_sandbox_id: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            t.sandbox.admin_delete_calls.load(Ordering::SeqCst),
            count,
            "legacy targetless cleanup deleted a managed container"
        );
    }

    struct UnreadablePlacement {
        rows: std::sync::Arc<attestor_shared::broker::InMemoryPlacementRepo>,
        fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl attestor_shared::broker::PlacementRepo for UnreadablePlacement {
        async fn record(&self, placement: &attestor_shared::broker::Placement) -> anyhow::Result<()> {
            self.rows.record(placement).await
        }
        async fn get(
            &self,
            sandbox_id: &str,
        ) -> anyhow::Result<Option<attestor_shared::broker::Placement>> {
            if self.fail.swap(false, Ordering::SeqCst) {
                anyhow::bail!("the placement store does not answer");
            }
            self.rows.get(sandbox_id).await
        }
        async fn get_many(
            &self,
            sandbox_ids: &[String],
        ) -> anyhow::Result<std::collections::HashMap<String, attestor_shared::broker::Placement>> {
            self.rows.get_many(sandbox_ids).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_row_at_rest_is_judged_with_its_own_placement() {
        let mut t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(7u64)),
            Some("sb-at-rest".into()),
        );
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Failed {
                    at: Utc::now(),
                    reason: "provision timeout".into(),
                },
            )
            .await
            .unwrap();
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            rows.get_mut(&seal).unwrap().updated_at =
                Utc::now() - chrono::Duration::minutes(60);
        }
        set_provider_state(&t, Some("started"), None);
        let preview = std::collections::BTreeMap::from([(
            8080u16,
            "https://8080-sb-at-rest.provider.test".to_string(),
        )]);
        let rows = attestor_shared::broker::in_memory_placements();
        attestor_shared::broker::PlacementRepo::record(
            rows.as_ref(),
            &attestor_shared::broker::Placement {
                sandbox_id: "sb-at-rest".into(),
                broker_app_id: "broker-app".into(),
                seal_id: seal,
                payer: Address::ZERO,
                provider_app_id: "provider-app".into(),
                preview_urls: preview.clone(),
                hourly_micros: None,
                stopped_hourly_micros: None,
            },
        )
        .await
        .unwrap();
        t.ctx.placements = std::sync::Arc::new(UnreadablePlacement {
            rows,
            fail: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
        let asked: std::sync::Mutex<
            Vec<(String, Option<std::collections::BTreeMap<u16, String>>)>,
        > = std::sync::Mutex::new(Vec::new());
        let healthz = {
            let asked = &asked;
            move |ask: (String, Option<std::collections::BTreeMap<u16, String>>)| {
                asked.lock().unwrap().push(ask);
                async move { false }
            }
        };
        stop_unjudged_sandboxes(&t.ctx, healthz).await;
        assert_eq!(t.sandbox.app_stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            asked.into_inner().unwrap(),
            vec![("sb-at-rest".to_string(), Some(preview))],
            "the probe is asked at the placement's preview address"
        );
    }

    use super::*;
    use attestor_shared::auth::delegation::{DelegationWire, SESSION_PRESET};

    const SESSION_OWNER_KEY: [u8; 32] = [0x31; 32];
    const SESSION_HOLDER_KEY: [u8; 32] = [0x32; 32];

    async fn session_fixture() -> (TestCtx, Address, Address) {
        let mut t = make_test_ctx();
        let owner = sign_operator_json(SESSION_OWNER_KEY, serde_json::json!({})).wallet_address;
        let holder = sign_operator_json(SESSION_HOLDER_KEY, serde_json::json!({})).wallet_address;
        let chain = Arc::new(attestor_shared::mocks::MockChain::new());
        chain.set_owner_of(owner);
        t.ctx.chain = chain;
        seed_deployment(
            &t.deployments,
            dummy_seal(),
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(42)),
            Some("sb-worker-1".into()),
        );
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            let d = rows.get_mut(&dummy_seal()).unwrap();
            d.owner = owner;
        }
        (t, owner, holder)
    }

    fn session_record(owner: Address, holder: Address) -> DelegationWire {
        DelegationWire {
            owner,
            holder,
            kind: "session".into(),
            agents: vec![],
            permissions: SESSION_PRESET
                .iter()
                .map(|p| p.as_str().to_string())
                .collect(),
            expires_at: Utc::now().timestamp() + 86_400,
            issued_at: Utc::now().timestamp(),
            id: B256::repeat_byte(0xee),
        }
    }

    fn operator_record(owner: Address, holder: Address, permissions: Vec<&str>) -> DelegationWire {
        DelegationWire {
            owner,
            holder,
            kind: "operator".into(),
            agents: vec![format!("{:#x}", dummy_seal())],
            permissions: permissions.into_iter().map(str::to_string).collect(),
            expires_at: 0,
            issued_at: Utc::now().timestamp() - 1,
            id: B256::repeat_byte(0xef),
        }
    }

    fn owner_signature(record: &DelegationWire, chain_id: u64, contract: Address) -> Vec<u8> {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        let owner = PrivateKeySigner::from_bytes(&B256::from(SESSION_OWNER_KEY)).unwrap();
        let digest = record.signing_hash(chain_id, contract).unwrap();
        owner.sign_hash_sync(&digest).unwrap().into()
    }

    fn holder_stop_envelope(t: &TestCtx, resource: &str) -> SandboxEnvelope {
        sign_operator_json(
            SESSION_HOLDER_KEY,
            serde_json::json!({
                "action": "stop",
                "expires_at": chrono::Utc::now().timestamp() + 120,
                "nonce": "worker-session-test",
                "payload": serde_json::json!({}),
                "resource_id": resource,
            }),
        )
    }

    #[tokio::test]
    async fn a_queued_stop_by_a_session_holder_is_authorized_from_the_seen_record() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        let record = session_record(owner, holder);
        t.ctx
            .delegations
            .record_seen(
                &record,
                &owner_signature(&record, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr),
                Utc::now(),
            )
            .await
            .unwrap();
        set_provider_state(&t, Some("running"), Some("running"));
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: holder_stop_envelope(&t, "sb-worker-1"),
            delegation: None,
            },
        )
        .await
        .expect("the worker re-authorizes the session holder from the remembered record");
        assert!(t.sandbox.app_stop_calls.load(Ordering::SeqCst) >= 1);
        assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 0);
        let calls = t.sandbox.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.method == "stop_as_app"
            && c.app_identity
            && c.sandbox_id.as_deref() == Some("sb-worker-1")));
        drop(calls);
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Stopped { .. }));
    }

    #[tokio::test]
    async fn an_operator_record_holder_stops_as_the_app_identity() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        let record = operator_record(owner, holder, vec!["stop"]);
        t.ctx
            .delegations
            .record_seen(
                &record,
                &owner_signature(&record, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr),
                Utc::now(),
            )
            .await
            .unwrap();
        set_provider_state(&t, Some("running"), Some("running"));
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: holder_stop_envelope(&t, "sb-worker-1"),
            delegation: None,
            },
        )
        .await
        .expect("an operator record with stop stops the agent as the app identity");
        assert!(t.sandbox.app_stop_calls.load(Ordering::SeqCst) >= 1);
        let calls = t.sandbox.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.method == "stop_as_app" && c.app_identity));
    }


    #[tokio::test]
    async fn a_record_held_by_the_agent_seal_of_another_agent_of_the_owner_authorizes_nothing() {
        let (t, owner, holder) = session_fixture().await;
        let other = SealId::repeat_byte(0x77);
        seed_deployment(
            &t.deployments,
            other,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            Some(U256::from(43)),
            Some("sb-worker-2".into()),
        );
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            let d = rows.get_mut(&other).unwrap();
            d.owner = owner;
            d.agent_seal_addr = holder;
        }
        let record = session_record(owner, holder);
        t.ctx
            .delegations
            .record_seen(
                &record,
                &owner_signature(&record, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr),
                Utc::now(),
            )
            .await
            .unwrap();
        set_provider_state(&t, Some("running"), Some("running"));
        let err = run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: dummy_seal(),
                sandbox_envelope: holder_stop_envelope(&t, "sb-worker-1"),
                delegation: None,
            },
        )
        .await
        .err()
        .expect("agent B's agentSeal cannot stop agent A through the worker");
        assert!(
            err.to_string().contains("holder_is_agent_seal"),
            "the worker names the record's refusal: {err}"
        );
        assert!(t.sandbox.app_stop_calls.load(Ordering::SeqCst) == 0);
    }

    #[tokio::test]
    async fn a_job_reads_its_own_record_by_owner_and_id_even_when_another_owner_squats_the_id() {
        use alloy::signers::{local::PrivateKeySigner, SignerSync as _};
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        let authorizing = session_record(owner, holder);
        t.ctx
            .delegations
            .record_seen(
                &authorizing,
                &owner_signature(&authorizing, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr),
                Utc::now(),
            )
            .await
            .unwrap();
        let squatter = PrivateKeySigner::random();
        let mut squatted = session_record(squatter.address(), holder);
        squatted.id = authorizing.id;
        let squatted_sig: Vec<u8> = {
            let digest = squatted
                .signing_hash(t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr)
                .unwrap();
            squatter.sign_hash_sync(&digest).unwrap().into()
        };
        t.ctx
            .delegations
            .record_seen(
                &squatted,
                &squatted_sig,
                Utc::now() + chrono::Duration::seconds(10),
            )
            .await
            .unwrap();
        set_provider_state(&t, Some("running"), Some("running"));
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                delegation: Some((owner, authorizing.id)),
                sandbox_envelope: holder_stop_envelope(&t, "sb-worker-1"),
            },
        )
        .await
        .expect("the job reads the record its route named, not the squatter's row with the same id");
        assert!(t.sandbox.app_stop_calls.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn the_worker_rechecks_the_job_s_own_record_not_the_latest_seen() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        let authorizing = session_record(owner, holder);
        t.ctx
            .delegations
            .record_seen(
                &authorizing,
                &owner_signature(&authorizing, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr),
                Utc::now(),
            )
            .await
            .unwrap();
        let mut later = session_record(owner, holder);
        later.id = B256::repeat_byte(0xed);
        later.permissions = vec!["status".into()];
        t.ctx
            .delegations
            .record_seen(
                &later,
                &owner_signature(&later, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr),
                Utc::now() + chrono::Duration::seconds(10),
            )
            .await
            .unwrap();
        set_provider_state(&t, Some("running"), Some("running"));
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                delegation: Some((owner, authorizing.id)),
                sandbox_envelope: holder_stop_envelope(&t, "sb-worker-1"),
            },
        )
        .await
        .expect("the job re-checks the record that authorized it");
        assert!(t.sandbox.app_stop_calls.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn a_queued_stop_after_revocation_is_refused() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        let record = session_record(owner, holder);
        t.ctx
            .delegations
            .record_seen(
                &record,
                &owner_signature(&record, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr),
                Utc::now(),
            )
            .await
            .unwrap();
        t.ctx
            .delegations
            .revoke(record.id, record.owner, Utc::now())
            .await
            .unwrap();
        let err = run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: holder_stop_envelope(&t, "sb-worker-1"),
            delegation: None,
            },
        )
        .await
        .err()
        .expect("a revoked record authorizes nothing at execution time");
        assert!(t.sandbox.stop_calls.load(Ordering::SeqCst) == 0);
        let _ = err;
    }

#[cfg(test)]
mod sandbox_grant_tests {
    use super::*;
    use attestor_shared::mocks::SandboxCall;
    use attestor_shared::JobPayload;

    fn holder_start_envelope(t: &TestCtx, resource: &str) -> SandboxEnvelope {
        sign_operator_json(
            SESSION_HOLDER_KEY,
            serde_json::json!({
                "action": "start",
                "expires_at": chrono::Utc::now().timestamp() + 120,
                "nonce": "worker-session-start-test",
                "payload": serde_json::json!({}),
                "resource_id": resource,
            }),
        )
    }

    async fn seed_session_start_state(t: &TestCtx, seal: SealId, owner: Address) {
        t.deployments
            .set_container_stage(
                seal,
                StageStatus::Stopped {
                    at: Utc::now(),
                    reason: "user".into(),
                },
            )
            .await
            .unwrap();
        let generation = t
            .deployments
            .prepare_status_boot(seal, Some([1u8; 32]), owner)
            .await
            .unwrap()
            .expect("generation");
        let sandbox_id = t.deployments.get(seal).await.unwrap().unwrap().sandbox_id;
        t.deployments
            .boot_authorizations
            .lock()
            .unwrap()
            .get_mut(&seal)
            .unwrap()
            .sandbox_id = sandbox_id;
        let _ = generation;
    }

    async fn record_seen(t: &TestCtx, record: &DelegationWire) {
        let signature = owner_signature(record, t.ctx.cfg.chain_id, t.ctx.cfg.agentic_id_addr);
        t.ctx
            .delegations
            .record_seen(record, &signature, Utc::now())
            .await
            .unwrap();
    }

    fn grant_warnings(t: &TestCtx) -> usize {
        t.events
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, WsEvent::ContainerWarning { reason, .. } if reason == "sandbox_grant_missing"))
            .count()
    }

    #[tokio::test]
    async fn an_operator_record_holder_starts_as_the_app_identity() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        seed_session_start_state(&t, seal, owner).await;
        let record = operator_record(owner, holder, vec!["start"]);
        record_seen(&t, &record).await;
        set_provider_state(&t, Some("stopped"), Some("stopped"));
        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: holder_start_envelope(&t, "sb-worker-1"),
            delegation: None,
            },
        )
        .await
        .expect("an operator record with start resumes the agent as the app identity");
        assert_eq!(t.sandbox.app_start_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_session_start_runs_as_the_app_identity() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        seed_session_start_state(&t, seal, owner).await;
        let record = session_record(owner, holder);
        record_seen(&t, &record).await;
        set_provider_state(&t, Some("stopped"), Some("stopped"));
        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: holder_start_envelope(&t, "sb-worker-1"),
            delegation: None,
            },
        )
        .await
        .expect("the session holder's start runs under the app identity");
        assert_eq!(t.sandbox.app_start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 0);
        let calls: Vec<SandboxCall> = t.sandbox.calls.lock().unwrap().clone();
        assert!(calls.iter().any(|c| c.method == "start_as_app"
            && c.app_identity
            && c.sandbox_id.as_deref() == Some("sb-worker-1")));
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(matches!(d.container_stage, StageStatus::Submitted { .. }));
    }

    #[tokio::test]
    async fn a_record_cannot_finish_a_deploy() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        seed_session_start_state(&t, seal, owner).await;
        let record = session_record(owner, holder);
        record_seen(&t, &record).await;
        set_provider_state(&t, Some("stopped"), Some("stopped"));
        {
            let failed = || StageStatus::Failed {
                at: Utc::now(),
                reason: "left by an earlier release".into(),
            };
            let mut rows = t.deployments.by_seal.lock().unwrap();
            let d = rows.get_mut(&seal).unwrap();
            d.agent_id = None;
            d.storage_stage = failed();
            d.mint_stage = failed();
            d.i_data = vec![artifact_with_ciphertext(0x72)];
            t.deployments
                .heartbeats
                .lock()
                .unwrap()
                .insert(seal, Utc::now());
        }
        let refused = run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: holder_start_envelope(&t, "sb-worker-1"),
                delegation: None,
            },
        )
        .await
        .expect_err("only the owner's wallet finishes a deploy");
        assert!(refused.to_string().contains("only its owner's wallet"));
        assert_eq!(t.storage.upload_calls.load(Ordering::SeqCst), 0);
        assert_eq!(t.chain.register_calls.load(Ordering::SeqCst), 0);
        assert_eq!(t.sandbox.app_start_calls.load(Ordering::SeqCst), 0);
        let said = t.events.events.lock().unwrap().iter().any(|e| {
            matches!(e, WsEvent::ContainerWarning { reason, .. } if reason.contains("only its owner's wallet"))
        });
        assert!(said);
    }

    #[tokio::test]
    async fn an_owner_start_uses_the_envelope_as_today() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        seed_deployment(
            &t.deployments,
            seal,
            Vec::new(),
            StageStatus::Confirmed { at: Utc::now() },
            StageStatus::Confirmed { at: Utc::now() },
            None,
            Some("sb-owner-1".into()),
        );
        let owner = dummy_envelope("start").wallet_address;
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            rows.get_mut(&seal).unwrap().owner = owner;
        }
        seed_session_start_state(&t, seal, owner).await;
        run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: dummy_envelope_for("start", "sb-owner-1"),
            delegation: None,
            },
        )
        .await
        .expect("the owner's start relays the envelope");
        assert_eq!(t.sandbox.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.app_start_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_v1_operator_stop_computes_no_epoch_time_backfill() {
        use attestor_shared::credentials_repo::CredentialRepo as _;
        let (t, owner, operator) = operator_fixture().await;
        let seal = dummy_seal();
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            rows.get_mut(&seal).unwrap().sandbox_id = Some("sb-op-2".into());
        }
        t.deployments.boot_authorizations.lock().unwrap().insert(
            seal,
            attestor_shared::auth::status::BootAuthorization {
                generation: 1,
                ticket_hash: [0x55; 32],
                ticket_issued_at: Some(Utc::now().timestamp()),
                enabled: false,
                started_at: 0,
                owner: Some(owner),
                sandbox_id: Some("sb-op-2".into()),
                container_pubkey: None,
                operator: Some(operator),
                operator_version: Some(1),
            },
        );
        t.ctx.credentials.set_epoch(seal, 5).await.unwrap();
        t.deployments
            .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
            .await
            .unwrap();
        set_provider_state(&t, Some("running"), Some("running"));
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: operator_envelope(&t, "stop", "sb-op-2", 1),
                delegation: None,
            },
        )
        .await
        .expect("a v1 operator job reads no ownership epoch time");
        assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_operator_stop_uses_the_envelope_as_today() {
        let (t, owner, operator) = operator_fixture().await;
        let seal = dummy_seal();
        {
            let mut rows = t.deployments.by_seal.lock().unwrap();
            rows.get_mut(&seal).unwrap().sandbox_id = Some("sb-op-1".into());
        }
        t.deployments.boot_authorizations.lock().unwrap().insert(
            seal,
            attestor_shared::auth::status::BootAuthorization {
                generation: 1,
                ticket_hash: [0x55; 32],
                ticket_issued_at: Some(Utc::now().timestamp()),
                enabled: false,
                started_at: 0,
                owner: Some(owner),
                sandbox_id: Some("sb-op-1".into()),
                container_pubkey: None,
                operator: Some(operator),
                operator_version: Some(1),
            },
        );
        t.deployments
            .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
            .await
            .unwrap();
        set_provider_state(&t, Some("running"), Some("running"));
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: operator_envelope(&t, "stop", "sb-op-1", 1),
            delegation: None,
            },
        )
        .await
        .expect("the operator's stop relays the envelope");
        assert_eq!(t.sandbox.stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t.sandbox.app_stop_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_app_start_refused_with_403_ends_stopped_with_the_grant_reason() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        seed_session_start_state(&t, seal, owner).await;
        let record = session_record(owner, holder);
        record_seen(&t, &record).await;
        set_provider_state(&t, Some("stopped"), Some("stopped"));
        t.sandbox.app_start_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(403);
        *t.sandbox.fail_msg.lock().unwrap() = Some("forbidden".into());
        let err = run(
            &t.ctx,
            JobPayload::SandboxStart {
                seal_id: seal,
                sandbox_envelope: holder_start_envelope(&t, "sb-worker-1"),
            delegation: None,
            },
        )
        .await
        .err()
        .expect("a revoked grant fails the start");
        assert!(err.to_string().contains("sandbox_grant_missing"), "{err:#}");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        match d.container_stage {
            StageStatus::Stopped { reason, .. } => {
                assert_eq!(reason, "sandbox_grant_missing");
            }
            other => panic!("expected Stopped, got {other:?}"),
        }
        assert_eq!(grant_warnings(&t), 1);
        let calls: Vec<SandboxCall> = t.sandbox.calls.lock().unwrap().clone();
        assert!(calls.iter().all(|c| c.method != "start"));
    }

    #[tokio::test]
    async fn an_app_stop_refused_with_403_records_the_refusal_without_a_grant_warning() {
        let (t, owner, holder) = session_fixture().await;
        let seal = dummy_seal();
        let record = session_record(owner, holder);
        record_seen(&t, &record).await;
        t.deployments
            .set_container_stage(seal, StageStatus::Confirmed { at: Utc::now() })
            .await
            .unwrap();
        set_provider_state(&t, Some("started"), None);
        t.sandbox.app_stop_fails.store(true, Ordering::SeqCst);
        *t.sandbox.fail_status.lock().unwrap() = Some(403);
        *t.sandbox.fail_msg.lock().unwrap() = Some("forbidden".into());
        run(
            &t.ctx,
            JobPayload::SandboxStop {
                seal_id: seal,
                sandbox_envelope: holder_stop_envelope(&t, "sb-worker-1"),
            delegation: None,
            },
        )
        .await
        .expect_err("a refused app stop fails the job for a retry");
        let d = t.deployments.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(d.container_stage, StageStatus::Confirmed { .. }),
            "got {:?}",
            d.container_stage
        );
        assert!(
            d.last_provision_error
                .as_deref()
                .is_some_and(|r| r.starts_with("stop refused: ")),
            "got {:?}",
            d.last_provision_error
        );
        assert_eq!(grant_warnings(&t), 0);
    }
}

    fn broker_error(op: &'static str, status: u16, code: &str, detail: &str) -> anyhow::Error {
        attestor_shared::broker::BrokerError {
            op,
            status,
            code: code.into(),
            detail: detail.into(),
            excluded_max_hourly: 0,
        }
        .into()
    }

    #[test]
    fn every_code_of_the_broker_reaches_the_owner_in_its_own_words() {
        let cases: Vec<(&'static str, u16, &'static str, &'static str)> = vec![
            ("create", 403, "verdict", "closed"),
            ("create", 403, "verdict", "sponsor_ending"),
            ("create", 403, "verdict", "sponsor_cap"),
            ("create", 403, "verdict", "pay_conflict"),
            ("create", 403, "verdict", "no_funds"),
            ("create", 403, "verdict", "account_budget"),
            ("create", 403, "verdict", "principal_budget"),
            ("create", 403, "verdict", "key_budget"),
            ("create", 403, "verdict", ""),
            ("create", 403, "insufficient_balance", ""),
            ("create", 403, "no_grant", "create"),
            ("create", 403, "unknown_key", ""),
            ("create", 403, "key_not_usable", ""),
            ("create", 409, "no_provider", ""),
            ("create", 409, "image_mismatch", ""),
            ("create", 504, "create_unanswered", ""),
            ("create", 503, "account_unavailable", ""),
            ("create", 403, "provider_code_not_approved", ""),
            ("create", 400, "Sandbox state change in progress", ""),
            ("create", 400, "bad_request", "regions"),
            ("create", 502, "", ""),
            ("create", 503, "", ""),
        ];
        for (op, status, code, detail) in cases {
            let error = broker_error(op, status, code, detail);
            let server = error
                .downcast_ref::<attestor_shared::broker::BrokerError>()
                .unwrap();
            let expected = server.sentence();
            let expected_transient = server.is_transient();
            let (transient, reason) =
                create_failure_reason(&error, "deploy again", "sandbox create");
            assert_eq!(reason, expected, "{code} {detail}");
            assert_eq!(transient, expected_transient, "{code} {detail}");
            assert!(!reason.to_lowercase().contains("deposit"), "{reason}");
            assert_eq!(row_words(&error), expected, "{code} {detail}");
        }
    }

    #[test]
    fn a_resume_failure_reads_the_brokers_words() {
        for error in [
            broker_error("start", 403, "insufficient_balance", ""),
            broker_error("start", 403, "no_grant", "start"),
            broker_error("start", 400, "Sandbox state change in progress", ""),
            broker_error("start", 503, "account_unavailable", ""),
        ] {
            let server = error
                .downcast_ref::<attestor_shared::broker::BrokerError>()
                .unwrap();
            let classified = classify_resume_failure(&error, &ProviderView::Unknown);
            assert_eq!(classified.hint, server.sentence(), "{}", server.code);
            assert_eq!(
                classified.transient,
                server.is_transient(),
                "{}",
                server.code
            );
            assert!(!classified.hint.to_lowercase().contains("deposit"));
        }
    }

    #[tokio::test]
    async fn a_reset_that_cannot_stop_a_placed_sandbox_warns_its_owner() {
        let t = make_test_ctx();
        let seal = dummy_seal();
        let refused = broker_error("stop", 403, "no_grant", "stop");
        let sentence = refused
            .downcast_ref::<attestor_shared::broker::BrokerError>()
            .unwrap()
            .sentence();
        t.ctx
            .placements
            .record(&attestor_shared::broker::Placement {
                sandbox_id: "sb-old".into(),
                broker_app_id: "broker-app".into(),
                seal_id: seal,
                payer: alloy::primitives::Address::ZERO,
                provider_app_id: "provider-app".into(),
                preview_urls: Default::default(),
                hourly_micros: None,
                stopped_hourly_micros: None,
            })
            .await
            .unwrap();
        let error = refuse_recreate_without_stopping(&t.ctx, seal, &refused).await;
        assert!(
            error.to_string().contains(&sentence),
            "the owner reads why: {error}"
        );
        let warned = t.events.events.lock().unwrap().iter().any(|event| {
            matches!(
                event,
                WsEvent::ContainerWarning { reason, .. } if reason.contains(&sentence)
            )
        });
        assert!(
            warned,
            "a placed sandbox's owner hears why it could not be stopped"
        );
    }
}
