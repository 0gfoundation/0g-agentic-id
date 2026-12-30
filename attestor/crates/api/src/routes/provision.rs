//! `GET`/`POST /provision` — a sealed container authenticates and receives
//! `agentSeal_priv`, its settings and a status token, all ECIES-encrypted to
//! its container key.
//!
//! The first provision of a container presents the v3 certificate the
//! sandbox provider wrote into its env (`SANDBOX_SEAL_ATTESTATION`, EIP-712
//! `ImageAttestation`). The attestor verifies it against the provider
//! instance discovery currently authenticates and records the conclusion:
//! container key, image hash and provider instance. Later boots of that
//! container send no certificate; they prove possession of the recorded key
//! and are re-checked against the current provider instance and the image
//! allowlist. Every request also carries a boot claim bound to the
//! owner-authorized ticket and generation.
//!
//! Under the layered runtime (sealed/LAYERS.md §10) discovery answers
//! `layered`; a container whose loader started sealed then names that
//! program's hash in the claim (ProvisionBoot.v2), and gets the key only
//! while the trust registry's sealed list holds it. A claim without a sealed
//! hash is an image without the loader (`attestor_shared::legacy`).
//!
//! Discovery also answers `hybrid_kem`. A layered container then adds a
//! one-time ML-KEM-768 key to its claim (ProvisionBoot.v3), and every
//! ciphertext of the answer is sealed to that key and the container key
//! together (`attestor_shared::hybrid_kem`), so recording the exchange today
//! gives a later quantum computer nothing. Only such an answer carries the
//! agent's post-quantum root.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::agent_storage::StorageAccess;
use attestor_shared::auth::status::{self, ServedSettings};
use attestor_shared::commits::{Loss, LAST_SAVE_WITHIN_SECS, OWN_LAST_SAVE_WITHIN_SECS};
use attestor_shared::{
    hybrid_kem, image_attestation, ContainerRecord, ProvisionRequest, ProvisionResponse, SealId, WsEvent,
};
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::Json;
use chrono::Utc;

/// A first certificate may be issued at most this long before its boot
/// ticket, and at most this far in the future.
const CERTIFICATE_WINDOW_SECS: i64 = 300;

#[derive(serde::Deserialize)]
pub struct BootQuery {
    pub seal_id: SealId,
}

pub async fn challenge(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<BootQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let auth = state
        .deployments
        .boot_authorization(query.seal_id)
        .await?
        .filter(|a| a.enabled)
        .ok_or_else(|| ApiError::forbidden("no authorized boot; reset required"))?;
    let recorded = state
        .deployments
        .get(query.seal_id)
        .await?
        .is_some_and(|d| d.container_record.is_some());
    Ok(Json(serde_json::json!({
        "generation": auth.generation,
        "certificate_required": !recorded,
        // Loader images wait until the attestor says so (sealed/LAYERS.md §10).
        "layered": true,
        "hybrid_kem": true,
    })))
}

/// Encrypts the answer of one `/provision` to its container: hybrid when the
/// claim named a one-time ML-KEM key, ECIES otherwise.
struct Sealer<'a> {
    crypto: &'a dyn attestor_shared::CryptoModule,
    container: &'a [u8],
    kem: Option<&'a [u8]>,
}

impl Sealer<'_> {
    fn seal(&self, context: &[u8], data: &[u8]) -> anyhow::Result<alloy::primitives::Bytes> {
        match self.kem {
            Some(kem_public_key) => Ok(hybrid_kem::seal(
                hybrid_kem::Recipient {
                    ec_public_key: self.container,
                    kem_public_key,
                },
                context,
                data,
            )?
            .into()),
            None => Ok(self.crypto.ecies_encrypt(data, self.container)?.into()),
        }
    }
}

/// Which container this request is for, decided before any key is handed out.
enum Boot {
    First(image_attestation::ParsedCertificate),
    Later(ContainerRecord),
}

pub async fn handle(
    State(state): State<AppState>,
    body: Result<Json<ProvisionRequest>, JsonRejection>,
) -> ApiResult<Json<ProvisionResponse>> {
    let Json(req) = body.map_err(|e| ApiError::bad_request(e.body_text()))?;
    tracing::info!(
        seal_id = ?req.seal_id,
        generation = req.boot_generation,
        certificate = req.certificate.is_some(),
        "provision request"
    );
    let seal_id = req.seal_id;
    let mut authorized = None;
    let result = provision(&state, req, &mut authorized).await;
    let Err(e) = &result else {
        return result.map(Json);
    };
    let Some(generation) = authorized else {
        // Not the authorized boot (stale, replayed or malformed): nothing
        // about the agent is known from it.
        tracing::info!(?seal_id, status = %e.status, error = %e.message, "provision rejected");
        return result.map(Json);
    };
    tracing::warn!(?seal_id, generation, status = %e.status, error = %e.message, "provision rejected");
    if e.code == "commit_running" {
        tell_the_row(&state, seal_id, &e.message).await;
    }
    let refused = matches!(
        e.status,
        axum::http::StatusCode::UNAUTHORIZED | axum::http::StatusCode::FORBIDDEN
    );
    if refused || matches!(e.code, "commits_off" | "storage_unavailable") {
        match state
            .deployments
            .record_provision_refusal(seal_id, e.message.clone(), Some(generation))
            .await
        {
            Ok(true) => tell_the_row(&state, seal_id, &e.message).await,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(?seal_id, %error, "recording the provision rejection failed");
            }
        }
    }
    result.map(Json)
}

async fn tell_the_row(state: &AppState, seal_id: SealId, reason: &str) {
    match state
        .deployments
        .set_container_warning(seal_id, reason.to_string(), Utc::now())
        .await
    {
        Ok(true) => {
            if let Err(error) = state
                .events
                .publish(WsEvent::ContainerWarning {
                    seal_id,
                    reason: reason.to_string(),
                })
                .await
            {
                tracing::warn!(?seal_id, %error, "publishing the provision rejection failed");
            }
        }
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(?seal_id, %error, "recording the provision rejection warning failed");
        }
    }
}

/// Runs a `/provision` request. `authorized` is set to the boot generation
/// once the request is known to come from the authorized boot (ticket,
/// generation, a strictly newer attempt, the persisted sandbox and the live
/// owner all check out).
async fn provision(
    state: &AppState,
    req: ProvisionRequest,
    authorized: &mut Option<i64>,
) -> ApiResult<ProvisionResponse> {
    // Formats first: nothing below runs on a malformed request.
    let claim = status::claimed_boot(&req)
        .map_err(|e| ApiError::bad_request(format!("boot claim: {e}")))?;
    let certificate = match &req.certificate {
        Some(certificate) => {
            let parsed = certificate
                .parse()
                .map_err(|e| ApiError::bad_request(e.to_string()))?;
            if parsed.seal_id != req.seal_id {
                return Err(ApiError::bad_request(
                    "certificate seal_id does not match the request",
                ));
            }
            Some(parsed)
        }
        None => None,
    };

    // Owner-authorized boot: generation, ticket, a strictly newer attempt,
    // the persisted sandbox and the live on-chain owner.
    let laps = attestor_shared::laps::Laps::begin();
    let (d, auth) = authorized_boot(state, req.seal_id, &claim).await?;
    laps.lap("boot");
    let image_hash = match (&certificate, &d.container_record) {
        (_, Some(record)) => Some(record.image_hash),
        (Some(certificate), None) => Some(certificate.image_hash),
        (None, None) => None,
    };
    let sandbox_id = d.sandbox_id.as_deref().unwrap_or_default();
    let wants_pq_root = state.cfg.pq_keys_enabled && req.kem_key().is_some();
    let checked_at = tokio::time::Instant::now();
    let (live_owner, operator, identity, image, listed, commits, seal_kp, pq_root, ahead) = tokio::join!(
        laps.beside("owner", attestor_shared::auth::operator::live_owner(state.chain.as_ref(), &d)),
        laps.beside("operator", async {
            match auth.operator {
                Some(_) => attestor_shared::auth::operator::validate_boot_operator(
                    state.chain.as_ref(),
                    state.crypto.as_ref(),
                    state.deployments.as_ref(),
                    state.cfg.chain_id,
                    state.cfg.agentic_id_addr,
                    &d,
                    &auth,
                )
                .await
                .map(|_| ())
                .map_err(super::lifecycle_auth::boot_authorization_error),
                None => Ok(()),
            }
        }),
        laps.beside("provider", state.sandbox.authenticated_service_identity(sandbox_id)),
        laps.beside("image", async {
            match image_hash {
                Some(hash) => allowed_image(state, hash).await,
                None => Ok(false),
            }
        }),
        laps.beside("sealed", async {
            match req.sealed_hash {
                Some(sealed) => is_listed_sealed(state, sealed).await,
                None => Ok(false),
            }
        }),
        laps.beside("may-save", state.chain.attestor_may_update()),
        laps.beside("seal-key", state.crypto.derive_agent_seal(req.seal_id)),
        laps.beside("pq-root", async {
            match wants_pq_root {
                true => state.crypto.derive_pq_root(req.seal_id).await.map(Some),
                false => Ok(None),
            }
        }),
        laps.beside("storage", storage_ahead(state, &d, &auth)),
    );
    laps.lap("checks");
    let owner = live_owner?;
    if d.agent_id.is_some() && auth.owner != Some(owner) {
        return Err(ApiError::forbidden(
            "boot authorization belongs to a previous owner",
        ));
    }
    operator?;
    if matches!(d.storage_stage, attestor_shared::StageStatus::Failed { .. })
        || matches!(d.mint_stage, attestor_shared::StageStatus::Failed { .. })
    {
        return Err(ApiError::conflict("identity_failed"));
    }
    *authorized = Some(auth.generation);

    let boot = match (certificate, d.container_record.clone()) {
        (Some(certificate), None) => Boot::First(certificate),
        // A retried first provision whose response was lost.
        (Some(certificate), Some(record)) if certificate.pubkey == record.pubkey => {
            Boot::Later(record)
        }
        (Some(_), Some(_)) => {
            return Err(ApiError::forbidden(
                "container key differs from record; reset required",
            ))
        }
        (None, Some(record)) => Boot::Later(record),
        (None, None) => return Err(ApiError::conflict("certificate_required")),
    };

    let identity = match identity {
        Ok(Some(identity)) if identity.expires_at > Utc::now().timestamp() => identity,
        Ok(_) => {
            return Err(ApiError::unavailable(
                "authenticated sandbox identity is unavailable or expired; retry",
            ));
        }
        Err(error) => {
            tracing::warn!(%error, "provision: sandbox discovery unavailable");
            return Err(ApiError::unavailable(
                "authenticated sandbox discovery failed; retry",
            ));
        }
    };

    let later = matches!(boot, Boot::Later(_));
    let record = match boot {
        Boot::First(certificate) => {
            // Only the container this attestor's create made may take the
            // agent key: the provider certified its key in the create
            // response. A sealed sandbox created at the provider directly is
            // certified too, and can carry the ticket, but has another key.
            match auth.container_pubkey.as_deref() {
                Some(key) if key == certificate.pubkey.as_ref() => {}
                Some(_) => {
                    return Err(ApiError::unauthorized(
                        "certificate is not for the sandbox this attestor created; reset required",
                    ));
                }
                None => {
                    return Err(ApiError::unauthorized(
                        "the sandbox provider reported no container key for this sandbox at create; reset required",
                    ));
                }
            }
            image_attestation::validate_scope(&certificate, &identity, Utc::now().timestamp())
                .map_err(|e| ApiError::unauthorized(e.to_string()))?;
            let signer = certificate
                .recover_signer()
                .map_err(|e| ApiError::unauthorized(format!("certificate signature: {e}")))?;
            if signer != identity.provider {
                return Err(ApiError::unauthorized(
                    "certificate signer is not the authenticated sandbox provider",
                ));
            }
            let ticket_issued_at = auth.ticket_issued_at.ok_or_else(|| {
                ApiError::forbidden("boot ticket predates certificate v3; reset required")
            })?;
            let issued_at = i64::try_from(certificate.issued_at).unwrap_or(i64::MAX);
            if issued_at < ticket_issued_at - CERTIFICATE_WINDOW_SECS
                || issued_at > Utc::now().timestamp() + CERTIFICATE_WINDOW_SECS
            {
                return Err(ApiError::unauthorized(
                    "certificate issued outside its boot ticket window",
                ));
            }
            if !image.clone()? {
                // Permanent: the image is baked into the container.
                return Err(ApiError::unauthorized(
                    "image_hash not in validFrameworkHashes",
                ));
            }
            ContainerRecord {
                pubkey: certificate.pubkey.clone(),
                image_hash: certificate.image_hash,
                provider: certificate.provider_instance(signer),
            }
        }
        Boot::Later(record) => record,
    };

    status::verify_boot_claim(&req, &claim, &record.pubkey, state.crypto.as_ref()).map_err(
        |_| ApiError::unauthorized("container signature does not match the container key"),
    )?;
    // The layered flow: the sealed program the loader started, which the
    // container signed into its claim, must be on the trust registry's sealed
    // list. A claim without one comes from an image without the loader.
    if let Some(sealed) = req.sealed_hash {
        // A chain that cannot be read is a 503, which sealed retries.
        let listed = listed?;
        if !listed {
            let reason = format!(
                "sealed 0x{} is not on the trust registry's sealed list; the container moves to the newest listed version",
                hex::encode(sealed)
            );
            if let Err(e) = state
                .deployments
                .record_provision_error(req.seal_id, reason.clone(), false, Some(claim.generation))
                .await
            {
                tracing::warn!(seal_id = ?req.seal_id, error = %e, "recording the sealed refusal failed");
            }
            *authorized = None;
            return Err(ApiError::forbidden(reason));
        }
    } else {
        // LEGACY(v1): such an image's sealed is the one its image hash covers.
        attestor_shared::legacy::sealed_covered_by_image();
    }
    // A recorded container stays trusted only while the provider instance
    // that certified it is the one discovery authenticates now, and its
    // image is still allowed.
    if later {
        if record.provider != identity.instance() {
            return Err(ApiError::forbidden(
                "provider instance no longer trusted; reset required",
            ));
        }
        if !image? {
            return Err(ApiError::unauthorized(
                "recorded image_hash not in validFrameworkHashes: the image was retired; reset required",
            ));
        }
    }

    let commits =
        commits.map_err(|e| ApiError::unavailable(format!("AgenticID could not be asked: {e}")))?;
    if !commits {
        refuse_an_agent_on_v2(state, &d).await?;
    }
    wait_for_saves(state, req.seal_id, claim.ticket_hash, Some(commits)).await?;
    laps.lap("last-save");
    let d = wait_for_the_owner(state, d, commits.then_some(owner)).await?;
    laps.lap("owner-sends");
    if checked_at.elapsed() > CHECKS_STAND {
        still_allowed(state, &d, owner, record.image_hash, req.sealed_hash).await?;
        laps.lap("checks-again");
    }

    let sealer = Sealer {
        crypto: state.crypto.as_ref(),
        container: record.pubkey.as_ref(),
        kem: req.kem_key(),
    };

    // Encrypt agentSeal_priv to the container.
    let seal_kp = seal_kp.map_err(|e| ApiError::internal(e.to_string()))?;
    let encrypted = sealer
        .seal(hybrid_kem::CONTEXT_PROVISION_AGENT_SEAL, &seal_kp.priv_key)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    // The post-quantum root, never under ECIES alone. A KMS failure fails the
    // provision (sealed retries a 5xx) rather than booting an agent that
    // cannot open the data keys sealed to it.
    let encrypted_pq_root = pq_root
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map(|root| {
            sealer
                .seal(hybrid_kem::CONTEXT_PROVISION_PQ_ROOT, &root)
                .map_err(|e| ApiError::internal(e.to_string()))
        })
        .transpose()?;

    // Attach the owner's settings document, sealed to the same key. Opaque
    // bytes in, opaque bytes out; no failure here may take down the boot — a
    // container with no document still comes up (the sealed side treats an
    // absent blob as "never configured").
    let mut served = None;
    let encrypted_settings = match settings_for_boot(state, &d, &claim, req.sealed_hash).await {
        Some((doc, version)) => match serde_json::to_vec(doc)
            .map_err(|e| anyhow::anyhow!("serialize settings: {e}"))
            .and_then(|bytes| {
                let ct = sealer.seal(hybrid_kem::CONTEXT_PROVISION_SETTINGS, &bytes)?;
                Ok((ct, status::settings_digest(&bytes)))
            }) {
            Ok((ct, digest)) => {
                served = Some(ServedSettings { version, digest });
                Some(ct)
            }
            Err(e) => {
                // Never log the document itself — only that it could not be
                // sealed. The agent boots unconfigured rather than not at all.
                tracing::warn!(
                    seal_id = ?req.seal_id,
                    error = %e,
                    "encrypt settings failed; provisioning without the owner document"
                );
                None
            }
        },
        None => None,
    };

    let encrypted_credentials = credentials_for_boot(state, req.seal_id)
        .await
        .and_then(|bytes| match sealer.seal(hybrid_kem::CONTEXT_PROVISION_CREDENTIALS, &bytes) {
            Ok(ct) => Some(ct),
            Err(e) => {
                tracing::warn!(
                    seal_id = ?req.seal_id,
                    error = %e,
                    "encrypt credentials failed; provisioning without them"
                );
                None
            }
        });

    // A fresh opaque status token per boot; only its hash is stored, beside
    // the settings actually served.
    let token = status::new_status_token();
    let bound = status::binding_hash(&token);
    let token_packet = serde_json::to_vec(&serde_json::json!({ "token": token }))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let encrypted_status_binding = sealer
        .seal(hybrid_kem::CONTEXT_PROVISION_STATUS, &token_packet)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let own_save_may_land = state
        .commits
        .own_last_save_expected(
            req.seal_id,
            chrono::Duration::seconds(OWN_SAVES_LAND_WITHIN_SECS),
        )
        .await?;
    // Last check before the commit: a rejected request writes nothing, so
    // the previous token and record stay as they were.
    if identity.expires_at <= Utc::now().timestamp() {
        return Err(ApiError::unavailable(
            "sandbox identity expired during provision; retry",
        ));
    }
    if !state
        .deployments
        .bind_status_boot(
            req.seal_id,
            &record,
            bound,
            served,
            &claim,
        )
        .await?
    {
        // Another boot or a lifecycle change won the race; this request no
        // longer speaks for the agent.
        *authorized = None;
        return Err(ApiError::forbidden(
            "boot authorization changed during provisioning",
        ));
    }
    laps.lap("answer");
    // The former container's last save may have come in up to this binding;
    // from here on no other boot can save. What it holds counts from now on.
    wait_for_saves(state, req.seal_id, claim.ticket_hash, None).await?;
    let (encrypted_storage, files_ahead) = if commits {
        let ahead = match ahead.filter(|_| !own_save_may_land && checked_at.elapsed() < CHECKS_STAND) {
            Some(ahead) if state.commits.last_block(req.seal_id).await? == ahead.saved => Some(ahead.access),
            _ => None,
        };
        storage_for_boot(state, req.seal_id, owner, ahead, later, &sealer).await?
    } else {
        (None, false)
    };
    let commit_block = last_save_is_in(state, req.seal_id, own_save_may_land).await?;
    let first_data = first_data_kept_for(state, &d).await;
    let loss = state.commits.lost_before(req.seal_id, claim.ticket_hash).await?;
    if commits && req.kem_key().is_some() {
        state.commits.may_save(req.seal_id, bound).await?;
    }
    if let Some(Loss { words, last_word: None }) = &loss {
        tracing::warn!(seal_id = ?req.seal_id, %words, "provision: the container before did not get everything saved");
    }
    let (lost, last_word) = loss.map_or((None, None), |loss| (Some(loss.words), loss.last_word));
    laps.lap("storage");
    tracing::info!(seal_id = ?req.seal_id, generation = claim.generation, ms = %laps, "provisioned");
    if !state
        .deployments
        .status_token_is_current(req.seal_id, bound)
        .await?
    {
        *authorized = None;
        return Err(ApiError::forbidden(
            "boot authorization changed during provisioning",
        ));
    }
    Ok(ProvisionResponse {
        encrypted_agent_seal_priv: encrypted,
        encrypted_settings,
        encrypted_credentials,
        encrypted_storage,
        commits: commits.then(|| "attestor".to_string()),
        commit_block: (commit_block > 0).then_some(commit_block),
        lost,
        last_word,
        owner: d.agent_id.is_some().then_some(owner),
        first_data,
        files_ahead,
        encrypted_status_binding,
        hybrid_data_keys: state.cfg.pq_data_keys_enabled && encrypted_pq_root.is_some(),
        encrypted_pq_root,
        owner_since: attestor_shared::credentials_repo::epoch_time_backfilled(
            state.chain.as_ref(),
            state.credentials.as_ref(),
            req.seal_id,
        )
        .await
        .map(Some)
        .unwrap_or_else(|e| {
            tracing::warn!(
                seal_id = ?req.seal_id,
                error = %e,
                "the transfer block time is unreadable; owner_since is null and sealed keeps whatever it held"
            );
            None
        }),
    })
}

const SAVES_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const SAVES_LOOK: std::time::Duration = std::time::Duration::from_millis(250);
const BINDING_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const BINDING_LOOK: std::time::Duration = std::time::Duration::from_millis(100);
const OWNER_WAIT: std::time::Duration = std::time::Duration::from_secs(20);
const CHECKS_STAND: std::time::Duration = std::time::Duration::from_secs(5);
const OWN_SAVES_LAND_WITHIN_SECS: i64 = 5 * 60;
const CLONES_OF_CLONES: usize = 16;

async fn wait_for_saves(
    state: &AppState,
    seal_id: SealId,
    ticket: [u8; 32],
    one_may_come: Option<bool>,
) -> ApiResult<()> {
    let within = chrono::Duration::seconds;
    let until = tokio::time::Instant::now() + SAVES_WAIT;
    loop {
        let expected = match one_may_come {
            Some(by_the_attestor) => {
                by_the_attestor
                    && state
                        .commits
                        .last_save_expected(seal_id, within(LAST_SAVE_WITHIN_SECS))
                        .await?
                    || state
                        .commits
                        .own_last_save_expected(seal_id, within(OWN_LAST_SAVE_WITHIN_SECS))
                        .await?
            }
            None => false,
        };
        let open = state.commits.holds_up_a_start(seal_id, ticket, None).await?;
        if !expected && !open {
            return Ok(());
        }
        if tokio::time::Instant::now() >= until {
            return Err(ApiError::with_code(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "commit_running",
                "what the agent saved last is still on its way to the chain; the agent starts when it is there",
            ));
        }
        tokio::time::sleep(SAVES_LOOK).await;
    }
}

async fn still_allowed(
    state: &AppState,
    d: &attestor_shared::Deployment,
    owner: alloy::primitives::Address,
    image_hash: alloy::primitives::B256,
    sealed: Option<alloy::primitives::B256>,
) -> ApiResult<()> {
    let (owner_now, image, listed) = tokio::join!(
        attestor_shared::auth::operator::live_owner(state.chain.as_ref(), d),
        allowed_image(state, image_hash),
        async {
            match sealed {
                Some(sealed) => is_listed_sealed(state, sealed).await,
                None => Ok(true),
            }
        },
    );
    let changed = if owner_now? != owner {
        "the agent's owner"
    } else if !image? {
        "the image list"
    } else if !listed? {
        "the sealed list"
    } else {
        return Ok(());
    };
    Err(ApiError::unavailable(format!(
        "{changed} has changed while this boot waited; retry"
    )))
}

async fn last_save_is_in(
    state: &AppState,
    seal_id: SealId,
    own_save_may_land: bool,
) -> ApiResult<u64> {
    let known = state.commits.last_block(seal_id).await?;
    if !own_save_may_land {
        return Ok(known);
    }
    let head = state
        .chain
        .head()
        .await
        .map_err(|e| ApiError::unavailable(format!("the newest block could not be read: {e}")))?;
    Ok(known.max(head.block))
}

async fn authorized_boot(
    state: &AppState,
    seal_id: SealId,
    claim: &status::BootClaim,
) -> ApiResult<(attestor_shared::Deployment, status::BootAuthorization)> {
    let unknown = || ApiError::forbidden("no authorized boot; reset required");
    let until = tokio::time::Instant::now() + BINDING_WAIT;
    let mut has_looked = false;
    loop {
        let auth = state
            .deployments
            .boot_authorization(seal_id)
            .await?
            .filter(|a| a.enabled)
            .ok_or_else(unknown)?;
        if auth.generation != claim.generation
            || auth.ticket_hash != claim.ticket_hash
            || auth.started_at >= claim.started_at
        {
            return Err(ApiError::forbidden("stale or unauthorized boot"));
        }
        let is_late = tokio::time::Instant::now() >= until;
        if auth.sandbox_id.is_some() || is_late || !has_looked {
            has_looked = true;
            let d = state.deployments.get(seal_id).await?.ok_or_else(unknown)?;
            let is_stopped = matches!(
                d.container_stage,
                attestor_shared::StageStatus::Stopped { .. }
            );
            let is_bound = d.sandbox_id.as_deref().is_some_and(|s| !s.is_empty())
                && auth.sandbox_id == d.sandbox_id;
            if is_bound && !is_stopped {
                return Ok((d, auth));
            }
            if is_stopped || is_late {
                return Err(ApiError::conflict(
                    "authorized sandbox ID is not persisted yet",
                ));
            }
        }
        tokio::time::sleep(BINDING_LOOK).await;
    }
}

async fn is_listed_sealed(state: &AppState, sealed: alloy::primitives::B256) -> ApiResult<bool> {
    let registry = state
        .chain
        .trust_registry()
        .await
        .map_err(|e| ApiError::unavailable(format!("trust registry lookup failed: {e}")))?;
    state
        .chain
        .is_listed(
            registry,
            attestor_shared::chain::trust_kind("sealed"),
            sealed,
        )
        .await
        .map_err(|e| ApiError::unavailable(format!("sealed list lookup failed: {e}")))
}

async fn wait_for_the_owner(
    state: &AppState,
    d: attestor_shared::Deployment,
    stores_for: Option<alloy::primitives::Address>,
) -> ApiResult<attestor_shared::Deployment> {
    let awaited = state.deployments.awaited_from_owner(d.seal_id).await?;
    let is_awaited = |until: Option<chrono::DateTime<Utc>>| {
        until.is_some_and(|until| attestor_shared::clock::now() < until)
    };
    let until = tokio::time::Instant::now() + OWNER_WAIT;
    let mut has_waited = false;
    loop {
        let (code, words, look) = if is_awaited(awaited.credentials_until)
            && credentials_for_boot(state, d.seal_id).await.is_none()
        {
            (
                "credentials_awaited",
                "the agent starts when its owner has stored its model key",
                BINDING_LOOK,
            )
        } else if is_awaited(awaited.storage_card_until)
            && !stores_with_a_card(state, d.seal_id, stores_for).await
        {
            (
                "storage_card_awaited",
                "the agent starts when its storage card is in force",
                SAVES_LOOK,
            )
        } else {
            break;
        };
        if tokio::time::Instant::now() >= until {
            return Err(ApiError::with_code(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                code,
                words,
            ));
        }
        has_waited = true;
        tokio::time::sleep(look).await;
    }
    if !has_waited {
        return Ok(d);
    }
    state
        .deployments
        .get(d.seal_id)
        .await?
        .ok_or_else(|| ApiError::forbidden("no authorized boot; reset required"))
}

async fn stores_with_a_card(
    state: &AppState,
    seal_id: SealId,
    owner: Option<alloy::primitives::Address>,
) -> bool {
    match owner {
        Some(owner) => matches!(state.storage.for_boot(seal_id, owner).await, Ok(Some(_))),
        None => true,
    }
}

async fn first_data_kept_for(
    state: &AppState,
    d: &attestor_shared::Deployment,
) -> Vec<alloy::primitives::B256> {
    let mut agents = vec![d.seal_id];
    let mut source = d.clone_params.as_ref().map(|clone| clone.source_seal_id);
    while let Some(seal_id) = source.filter(|s| agents.len() <= CLONES_OF_CLONES && !agents.contains(s)) {
        agents.push(seal_id);
        let row = state.deployments.get(seal_id).await.ok().flatten();
        source = row.and_then(|d| d.clone_params).map(|clone| clone.source_seal_id);
    }
    match state.first_data.kept_for(&agents).await {
        Ok(roots) => roots,
        Err(error) => {
            tracing::warn!(seal_id = ?d.seal_id, %error, "the first data kept for this boot could not be read; it is read from the storage");
            Vec::new()
        }
    }
}

async fn refuse_an_agent_on_v2(
    state: &AppState,
    d: &attestor_shared::Deployment,
) -> ApiResult<()> {
    let Some(agent) = d.agent_id else {
        return Ok(());
    };
    let entries = attestor_shared::auth::operator::once_known(d, || {
        state.chain.intelligent_datas_of(agent)
    })
    .await
    .map_err(|e| ApiError::unavailable(format!("AgenticID could not be asked: {e}")))?;
    if entries
        .iter()
        .any(|e| attestor_shared::commits::is_on_v2(&e.description))
    {
        return Err(ApiError::with_code(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "commits_off",
            "the agent's data is on 0G Storage v2, which this attestor may not write at the moment; the agent starts when it may again",
        ));
    }
    Ok(())
}

struct StorageAhead {
    saved: u64,
    access: StorageAccess,
}

async fn storage_ahead(
    state: &AppState,
    d: &attestor_shared::Deployment,
    auth: &status::BootAuthorization,
) -> Option<StorageAhead> {
    let owner = auth.owner.filter(|_| d.agent_id.is_some())?;
    let saved = state.commits.last_block(d.seal_id).await.ok()?;
    let access = state.storage.for_boot(d.seal_id, owner).await.ok()??;
    Some(StorageAhead { saved, access })
}

async fn storage_for_boot(
    state: &AppState,
    seal_id: SealId,
    owner: alloy::primitives::Address,
    ahead: Option<StorageAccess>,
    has_a_disk: bool,
    sealer: &Sealer<'_>,
) -> ApiResult<(Option<alloy::primitives::Bytes>, bool)> {
    let access = match ahead {
        Some(access) => Some(access),
        None => state
            .storage
            .for_boot(seal_id, owner)
            .await
            .map_err(|e| {
                ApiError::with_code(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    "storage_unavailable",
                    e.to_string(),
                )
            })?,
    };
    let Some(mut access) = access else {
        return Ok((None, false));
    };
    if has_a_disk {
        access.files.clear();
    }
    let document = serde_json::to_vec(&access).map_err(|e| ApiError::internal(e.to_string()))?;
    let sealed = sealer
        .seal(hybrid_kem::CONTEXT_PROVISION_STORAGE, &document)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let files_ahead = !has_a_disk && state.storage.offer_files(seal_id, &access);
    Ok((Some(sealed), files_ahead))
}

async fn credentials_for_boot(state: &AppState, seal_id: SealId) -> Option<Vec<u8>> {
    let epoch = match state.credentials.epoch(seal_id).await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(seal_id = ?seal_id, error = %e, "credential epoch lookup failed");
            return None;
        }
    };
    let stored = match state.credentials.get(seal_id).await {
        Ok(Some(c)) if c.owner_epoch == epoch => c,
        Ok(_) => return None,
        Err(e) => {
            tracing::warn!(seal_id = ?seal_id, error = %e, "credential lookup failed");
            return None;
        }
    };
    let mut document = stored.document;
    document["writebacks"] = stored.writebacks;
    serde_json::to_vec(&serde_json::json!({"document": document, "owner_epoch": epoch})).ok()
}

/// `validFrameworkHashes` membership. A chain error (wrong contract, RPC
/// down) is a 500 rather than a verdict.
async fn allowed_image(state: &AppState, image_hash: alloy::primitives::B256) -> ApiResult<bool> {
    state
        .chain
        .is_valid_framework_hash(image_hash)
        .await
        .map_err(|e| ApiError::internal(format!("framework whitelist check failed: {e}")))
}

/// The document this boot should run on, and the bookkeeping that decides
/// it.
///
/// `settings` is what the owner last wrote; `settings_last_good` is what a
/// container last booted on successfully. The first boot after a push always
/// gets the owner's current document — a read-time preference for
/// last-known-good would mean a new document could never earn a
/// confirmation.
///
/// Past the first, it gets the last one that worked. The counter is what
/// distinguishes the two: `/provision` bumps `settings_attempts` while the
/// current version is unconfirmed, and a container that keeps coming back
/// without ever reporting `running` is, by that fact, not booting on it.
/// Attempts are counted per boot: sealed retries a failed or lost
/// `/provision` under the same boot ID, and such a retry is the same
/// attempt, so it is served the same document. A transfer from the bootstrap
/// sealed to the binary pinned by that document also counts as one attempt.
/// Keying the fallback on repeated attempts rather than on an error report
/// is deliberate — an error report arrives on every failing heartbeat, so
/// reverting there made it impossible to land a configuration change while
/// an agent is unhealthy, which is exactly when an owner most needs to.
///
/// `settings_last_good` alone (no current document) is only a stand-in for a
/// row that somehow has one without the other.
async fn settings_for_boot<'a>(
    state: &AppState,
    d: &'a attestor_shared::Deployment,
    claim: &status::BootClaim,
    sealed: Option<alloy::primitives::B256>,
) -> Option<(&'a serde_json::Value, i64)> {
    let current = if let Some(doc) = d.settings.as_ref() {
        (doc, d.settings_version)
    } else {
        (d.settings_last_good.as_ref()?, d.settings_confirmed_version)
    };
    if d.settings_version <= d.settings_confirmed_version {
        // Already confirmed by a boot — nothing to count, nothing to fall
        // back from.
        return Some(current);
    }

    // Count this boot against the unconfirmed document (a retry by the same
    // boot is not counted again). A failure to record it must not fail the
    // boot: treat the attempt as the first, i.e. serve what the owner asked
    // for.
    let pin = current
        .0
        .pointer("/versions/sealed")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.trim().parse().ok());
    let boot = attestor_shared::SettingsBoot::new(claim.boot_id, sealed, pin);
    let attempts = match state
        .deployments
        .note_settings_attempt(
            d.seal_id,
            d.settings_version,
            Some(claim.generation),
            Some(boot),
        )
        .await
    {
        Ok(Some(n)) => n,
        Ok(None) => return Some(current), // confirmed or version/generation changed; final boot CAS still fences the response
        Err(e) => {
            tracing::warn!(
                seal_id = ?d.seal_id,
                error = %e,
                "note_settings_attempt failed; serving the current settings document"
            );
            1
        }
    };
    if attestor_shared::settings_fallback_serves(attempts, d.settings_last_good.is_some()) {
        if let Some(last_good) = d.settings_last_good.as_ref() {
            // Version numbers only — never the documents themselves.
            tracing::warn!(
                seal_id = ?d.seal_id,
                attempts,
                version = d.settings_version,
                confirmed_version = d.settings_confirmed_version,
                "settings version has not confirmed after repeated boots; serving the last known good"
            );
            return Some((last_good, d.settings_confirmed_version));
        }
    }
    Some(current)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::state::AppState;
    use alloy::primitives::{keccak256, Address, B256};
    use alloy::signers::k256::ecdsa::SigningKey;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use attestor_shared::auth::status::{binding_hash, boot_signing_message};
    use attestor_shared::agent_storage::mocks::MockAgentStorage;
    use attestor_shared::broker::{InMemoryPlacementRepo, Placement, PlacementRepo};
    use attestor_shared::broker_mocks::{account_way, MockBroker, MockProviders, BROKER_APP};
    use attestor_shared::commits::{AgentCommit, CommitStore, InMemoryCommitStore, KnownBoot, Outcome};
    use attestor_shared::crypto::RealCrypto;
    use attestor_shared::identity::SandboxServiceIdentity;
    use attestor_shared::sandbox_ways::{InMemorySpentEnvelopes, SandboxWays};
    use attestor_shared::image_attestation::Certificate;
    use attestor_shared::mocks::{
        signed_certificate, ConfigurableSandbox, InMemoryDeploymentRepo, InMemoryEventBus,
        InMemoryIdempotencyStore, InMemoryJobQueue, MockChain,
    };
    use attestor_shared::{derive_phase, Config, Deployment, DeploymentRepo, StageStatus};
    use axum::http::StatusCode;
    use std::sync::Arc;

    // The container's key. Fixed so the test can decrypt what the handler
    // sealed to it.
    const CONTAINER_PRIV: [u8; 32] = [0x33; 32];
    const OTHER_CONTAINER_PRIV: [u8; 32] = [0x44; 32];
    const SEAL: [u8; 32] = [0xaa; 32];
    const IMAGE: [u8; 32] = [0x11; 32];

    pub(crate) fn test_config() -> Config {
        Config {
            chain_rpc: "http://localhost:0".into(),
            chain_id: 1,
            agentic_id_addr: Address::ZERO,
            canonical_addr: Address::ZERO,
            tapp_registry_addr: Address::ZERO,
            storage_indexer: "indexer".into(),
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
            sandbox_snapshot: "0g-test-sealed".into(),
            sandbox_public_ports: vec![],
            secret_env_enabled: false,
            pq_keys_enabled: false,
            pq_data_keys_enabled: false,

            cli_latest: String::new(),
            cli_notes: String::new(),
            releases_file: String::new(),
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
            agent_serve_path: "/hello".into(),
            agent_dashboard_port: 8080,
            agent_dashboard_path: "/dashboard".into(),
        }
    }

    fn ticket() -> String {
        "11".repeat(32)
    }

    fn pubkey(private: [u8; 32]) -> Vec<u8> {
        SigningKey::from_bytes(&private.into())
            .unwrap()
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec()
    }

    fn provider_key() -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(0x55)).unwrap()
    }

    fn identity() -> SandboxServiceIdentity {
        SandboxServiceIdentity {
            provider: provider_key().address(),
            chain_id: 16602,
            registry_address: Address::repeat_byte(0x11),
            app_id: "sandbox-test".into(),
            registered_at: 100,
            expires_at: Utc::now().timestamp() + 300,
        }
    }

    fn set_identity(state: &mut AppState, identity: SandboxServiceIdentity) {
        let sandbox = Arc::new(ConfigurableSandbox::new());
        *sandbox.authenticated_identity.lock().unwrap() = Some(identity);
        state.sandbox = sandbox;
    }

    fn certificate_at(seal: B256, private: [u8; 32], issued_at: i64) -> Certificate {
        signed_certificate(
            &provider_key(),
            &identity(),
            seal,
            &pubkey(private),
            B256::from(IMAGE),
            issued_at as u64,
        )
    }

    fn certificate(seal: B256, private: [u8; 32]) -> Certificate {
        certificate_at(seal, private, Utc::now().timestamp())
    }

    /// A fresh boot ID per request: each one models a new container boot.
    fn next_boot_id() -> B256 {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        keccak256(
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .to_be_bytes(),
        )
    }

    /// The same boot asking again, as sealed does after a 5xx or a lost
    /// response: same boot ID, a later `boot_started_at`.
    async fn retried(
        repo: &InMemoryDeploymentRepo,
        mut req: ProvisionRequest,
        private: [u8; 32],
    ) -> ProvisionRequest {
        let auth = repo.boot_authorization(req.seal_id).await.unwrap().unwrap();
        req.boot_started_at = req.boot_started_at.max(auth.started_at) + 1;
        sign_claim(&mut req, private);
        req
    }

    /// A boot claim for the current authorization, signed by `private`, with
    /// a strictly newer `boot_started_at` than any accepted attempt.
    async fn request(
        repo: &InMemoryDeploymentRepo,
        seal: B256,
        private: [u8; 32],
        certificate: Option<Certificate>,
    ) -> ProvisionRequest {
        let auth = repo.boot_authorization(seal).await.unwrap().unwrap();
        let mut req = ProvisionRequest {
            seal_id: seal,
            certificate,
            boot_ticket: ticket(),
            boot_generation: auth.generation,
            boot_id: next_boot_id(),
            boot_started_at: auth
                .started_at
                .max(Utc::now().timestamp_nanos_opt().unwrap())
                + 1,
            sealed_hash: None,
            kem_public_key: None,
            container_signature: Default::default(),
        };
        sign_claim(&mut req, private);
        req
    }

    fn sign_claim(req: &mut ProvisionRequest, private: [u8; 32]) {
        let message = boot_signing_message(
            req.seal_id,
            req.boot_generation,
            &binding_hash(&req.boot_ticket),
            req.boot_id,
            req.boot_started_at,
            req.sealed_hash,
            req.kem_key(),
        );
        req.container_signature = PrivateKeySigner::from_bytes(&private.into())
            .unwrap()
            .sign_hash_sync(&keccak256(message.as_bytes()))
            .unwrap()
            .as_bytes()
            .into();
    }

    async fn first(repo: &InMemoryDeploymentRepo, seal: B256) -> ProvisionRequest {
        request(
            repo,
            seal,
            CONTAINER_PRIV,
            Some(certificate(seal, CONTAINER_PRIV)),
        )
        .await
    }

    async fn later(repo: &InMemoryDeploymentRepo, seal: B256) -> ProvisionRequest {
        request(repo, seal, CONTAINER_PRIV, None).await
    }

    async fn call(state: &AppState, req: ProvisionRequest) -> ApiResult<ProvisionResponse> {
        handle(State(state.clone()), Ok(Json(req)))
            .await
            .map(|j| j.0)
    }

    /// A deployment with an owner-authorized create whose sandbox ID is
    /// persisted. A seeded document counts as version 1 and unconfirmed —
    /// the state right after an owner write, before any boot has reported.
    async fn setup(
        settings: Option<serde_json::Value>,
    ) -> (AppState, Arc<InMemoryDeploymentRepo>, B256) {
        let settings_version = i64::from(settings.is_some());
        let repo = Arc::new(InMemoryDeploymentRepo::new());
        let seal_id = B256::from_slice(&SEAL);
        let now = chrono::Utc::now();
        repo.seed(Deployment {
            seal_id,
            agent_seal_addr: Address::from([0x22; 20]),
            owner: Address::from([0x44; 20]),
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
            container_stage: StageStatus::Submitted {
                tx_hash: None,
                at: now,
            },
            sandbox_id: None,
            provisioned_at: None,
            container_record: None,
            provision_deadline: None,
            provision_timeout_reason: None,
            start_seen_at: None,
            last_provision_error: None, last_provision_refusal: None,
            last_provision_error_at: None,
            container_status: None,
            settings,
            settings_last_good: None,
            settings_version,
            settings_confirmed_version: 0,
            settings_attempts: 0,
            created_at: now,
            updated_at: now,
        });
        repo.prepare_status_boot(seal_id, Some(binding_hash(&ticket())), Address::ZERO)
            .await
            .unwrap();
        repo.set_sandbox_id(seal_id, "sb-1".into(), Some(pubkey(CONTAINER_PRIV)))
            .await
            .unwrap();
        let mut state = AppState {
            providers: Arc::new(
                attestor_shared::provider_registry::MemoryProviderRegistry::default(),
            ),
            cfg: test_config(),
            crypto: Arc::new(RealCrypto::new_for_test([0u8; 32])),
            chain: Arc::new(MockChain::new()),
            sandbox: Arc::new(ConfigurableSandbox::new()),
            deployments: repo.clone(),
            credentials: attestor_shared::credentials_repo::in_memory(),
            notify: None,
            idempotency: Arc::new(InMemoryIdempotencyStore::new()),
            jobs: Arc::new(InMemoryJobQueue::new()),
            events: Arc::new(InMemoryEventBus::new()),
            delegations: attestor_shared::auth::delegation_store::in_memory(),
            ways: attestor_shared::mocks::deposit_only(),
            sandbox_grantee: None,
            storage: Arc::new(attestor_shared::agent_storage::NoStorage),
            commits: attestor_shared::commits::InMemoryCommitStore::new(),
            first_data: attestor_shared::first_data::InMemoryFirstData::new(),
        };
        set_identity(&mut state, identity());
        (state, repo, seal_id)
    }

    async fn certificate_required(state: &AppState, seal_id: B256) -> bool {
        challenge(
            State(state.clone()),
            axum::extract::Query(BootQuery { seal_id }),
        )
        .await
        .unwrap()
        .0["certificate_required"]
            .as_bool()
            .unwrap()
    }

    fn decrypt(state: &AppState, ct: &[u8], private: [u8; 32]) -> Vec<u8> {
        state.crypto.ecies_decrypt(ct, &private).unwrap()
    }

    fn a_payload(seal: B256, last: bool) -> String {
        serde_json::json!({
            "v": 1, "seal_id": seal, "agent_id": "1", "base": B256::ZERO,
            "entries": [{"description": "{}", "hash": B256::ZERO}], "sealed_keys": ["0xaa"], "files": [],
            "last": last,
        })
        .to_string()
    }

    fn a_commit(seal: B256) -> AgentCommit {
        AgentCommit::parse(&a_payload(seal, false)).unwrap()
    }

    fn some_storage() -> StorageAccess {
        StorageAccess {
            version: 1,
            relayer: "https://storage.test".into(),
            chain_id: 1,
            payouts: "0x".into(),
            write: None,
            read: vec![],
            files: vec![],
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_new_disk_is_told_which_files_to_read() {
        use attestor_shared::agent_storage::{mocks::StorageCall, FileToRead};
        let (mut state, repo, seal) = setup(None).await;
        let (chain, storage) = (Arc::new(MockChain::new()), MockAgentStorage::new());
        chain.updates.allowed.store(true, std::sync::atomic::Ordering::SeqCst);
        (state.chain, state.storage) = (chain, storage.clone());
        let files = vec![FileToRead { account: "one".into(), hash: B256::repeat_byte(3), size: 700 }];
        *storage.boot.lock().unwrap() = Some(StorageAccess { files: files.clone(), ..some_storage() });
        for (req, told) in [(first(&repo, seal).await, Some(files)), (later(&repo, seal).await, None)] {
            let resp = call(&state, req).await.unwrap();
            assert_eq!(resp.files_ahead, told.is_some(), "only then does it ask for them here");
            let sealed = decrypt(&state, &resp.encrypted_storage.unwrap(), CONTAINER_PRIV);
            let access: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
            assert_eq!(access.get("files"), told.map(|files| serde_json::json!(files)).as_ref());
        }
        let offers = |call: &StorageCall| matches!(call, StorageCall::OfferFiles(..));
        let offers: Vec<_> = storage.calls().into_iter().filter(offers).collect();
        assert_eq!(offers, [StorageCall::OfferFiles(seal, vec![B256::repeat_byte(3)])]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_boot_is_told_who_commits_and_gets_its_storage_only_then() {
        use attestor_shared::agent_storage::StorageError;
        use std::sync::atomic::Ordering;
        let (mut state, repo, seal) = setup(None).await;
        let (chain, storage) = (Arc::new(MockChain::new()), MockAgentStorage::new());
        state.chain = chain.clone();
        state.storage = storage.clone();
        let access = some_storage();
        *storage.boot.lock().unwrap() = Some(access.clone());
        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!((&resp.commits, &resp.encrypted_storage), (&None, &None));
        assert!(!serde_json::to_string(&resp).unwrap().contains("commits"));

        chain.updates.allowed.store(true, Ordering::SeqCst);
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!(resp.commits.as_deref(), Some("attestor"));
        let sealed = decrypt(&state, &resp.encrypted_storage.unwrap(), CONTAINER_PRIV);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&sealed).unwrap(),
            serde_json::to_value(&access).unwrap()
        );
        *storage.boot.lock().unwrap() = None;
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!((resp.commits.as_deref(), resp.encrypted_storage), (Some("attestor"), None));

        storage.refuse("for_boot", StorageError::Unavailable("not now".into()));
        let e = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!((e.status, e.code), (StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable"));
        assert_eq!(reasons(&repo, seal).await, [Some(e.message.clone()), Some(e.message)]);
        chain.updates.unreadable.store(true, Ordering::SeqCst);
        let e = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE, "never an answer that sounds like the old way");
    }

    async fn reasons(repo: &InMemoryDeploymentRepo, seal: B256) -> [Option<String>; 2] {
        let d = repo.get(seal).await.unwrap().unwrap();
        [d.container_status.and_then(|s| s.reason), d.last_provision_refusal]
    }

    #[tokio::test(start_paused = true)]
    async fn the_keys_go_only_to_a_boot_that_is_still_the_present_one() {
        use std::time::Duration;
        for ended in [true, false] {
            let (mut state, repo, seal) = setup(None).await;
            let s = saving(&mut state, seal);
            s.storage.slow_down("for_boot", Duration::from_secs(3));
            let ((), answer) = tokio::join!(
                async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if ended {
                        repo.status_bindings.lock().unwrap().remove(&seal);
                    }
                },
                async { call(&state, first(&repo, seal).await).await }
            );
            if ended {
                assert_eq!(answer.unwrap_err().status, StatusCode::FORBIDDEN);
                assert_eq!(reasons(&repo, seal).await, [None, None], "nothing is wrong with the agent");
            } else {
                answer.unwrap();
            }
        }
    }

    struct Saving {
        commits: Arc<InMemoryCommitStore>,
        chain: Arc<MockChain>,
        storage: Arc<MockAgentStorage>,
        seal: B256,
    }

    const THEN: [u8; 32] = [7; 32];

    /// An attestor that sends the saves of agents.
    fn saving(state: &mut AppState, seal: B256) -> Saving {
        let s = Saving {
            commits: InMemoryCommitStore::new(),
            chain: Arc::new(MockChain::new()),
            storage: MockAgentStorage::new(),
            seal,
        };
        s.chain.updates.allowed.store(true, std::sync::atomic::Ordering::SeqCst);
        state.commits = s.commits.clone();
        state.chain = s.chain.clone();
        state.storage = s.storage.clone();
        s
    }

    impl Saving {
        async fn hand_in(&self) {
            self.commits
                .submit(&a_commit(self.seal), THEN, Address::ZERO, Utc::now())
                .await
                .unwrap();
        }

        async fn settle(&self, outcome: Outcome) {
            let open = self.commits.claim("w", Utc::now()).await.unwrap().unwrap();
            self.commits
                .settle(self.seal, open.number, &open.claim, &outcome, false, Utc::now())
                .await
                .unwrap();
        }

        fn boots(&self, closed_ticket: Option<[u8; 32]>, closed_ago: i64) {
            self.commits.know(
                self.seal,
                KnownBoot {
                    ticket: Some(binding_hash(&ticket())),
                    closed: Some((
                        THEN,
                        attestor_shared::clock::now() - chrono::Duration::seconds(closed_ago),
                    )),
                    closed_ticket,
                    saving: Some(THEN),
                    ran: Some((THEN, closed_ticket)),
                    ..Default::default()
                },
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_storage_got_beside_the_checks_counts_while_nothing_was_saved_since() {
        use attestor_shared::agent_storage::{mocks::StorageCall, FileToRead};
        use futures::FutureExt;
        for saves_meanwhile in [false, true] {
            let (mut state, repo, seal) = setup(None).await;
            repo.set_agent_id(seal, alloy::primitives::U256::from(7u64)).await.unwrap();
            let s = saving(&mut state, seal);
            let with = |size| StorageAccess {
                files: vec![FileToRead { account: "one".into(), hash: B256::repeat_byte(3), size }],
                ..some_storage()
            };
            *s.storage.boot.lock().unwrap() = Some(with(1));
            if saves_meanwhile {
                let (commits, storage, then) = (s.commits.clone(), s.storage.clone(), with(2));
                *repo.on_bind.lock().unwrap() = Some(Box::new(move |seal| {
                    let save = async {
                        commits.submit(&a_commit(seal), THEN, Address::ZERO, Utc::now()).await.unwrap();
                        let open = commits.claim("w", Utc::now()).await.unwrap().unwrap();
                        let done = commit_done(90);
                        commits.settle(seal, open.number, &open.claim, &done, false, Utc::now()).await.unwrap();
                    };
                    save.now_or_never().unwrap();
                    *storage.boot.lock().unwrap() = Some(then.clone());
                }));
            }
            let resp = call(&state, first(&repo, seal).await).await.unwrap();
            let sealed = decrypt(&state, &resp.encrypted_storage.unwrap(), CONTAINER_PRIV);
            let access: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
            assert_eq!(access["files"][0]["size"], 1 + u64::from(saves_meanwhile));
            let calls = s.storage.calls();
            let asked = calls.iter().filter(|c| matches!(c, StorageCall::ForBoot(..))).count();
            assert_eq!(asked, 1 + usize::from(saves_meanwhile));
        }
    }

    fn commit_done(block: u64) -> Outcome {
        Outcome::Done { tx_hash: None, block }
    }

    #[tokio::test(start_paused = true)]
    async fn a_boot_waits_for_what_the_agent_saved_last() {
        let (mut state, repo, seal) = setup(None).await;
        let s = saving(&mut state, seal);
        s.hand_in().await;
        let e = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!((e.status, e.code), (StatusCode::SERVICE_UNAVAILABLE, "commit_running"));
        let said = reasons(&repo, seal).await;
        assert_eq!(said, [Some(e.message), None], "the owner sees why it does not start");

        let started = tokio::time::Instant::now();
        let ((), resp) = tokio::join!(
            async {
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                s.settle(commit_done(12)).await;
                *s.storage.boot.lock().unwrap() = Some(some_storage());
            },
            async { call(&state, first(&repo, seal).await).await.unwrap() }
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(6));
        assert_eq!(resp.commit_block, Some(12));
        assert!(
            resp.encrypted_storage.is_some(),
            "the save has moved the agent to the new storage while the boot waited"
        );
        let started = tokio::time::Instant::now();
        call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!(started.elapsed(), std::time::Duration::ZERO, "nothing open, nothing waited for");
    }

    #[tokio::test(start_paused = true)]
    async fn a_boot_that_waits_does_not_use_up_new_settings() {
        let (old, new) = (serde_json::json!({"model": "old"}), serde_json::json!({"model": "new"}));
        let (mut state, repo, seal) = setup(Some(old)).await;
        let generation = repo.boot_authorization(seal).await.unwrap().map(|a| a.generation);
        repo.note_settings_attempt(seal, 1, generation, None).await.unwrap();
        repo.promote_settings_last_good(seal).await.unwrap();
        repo.set_settings(seal, new.clone(), 1).await.unwrap();
        let s = saving(&mut state, seal);
        s.hand_in().await;
        let mut request = first(&repo, seal).await;
        for _ in 0..3 {
            let e = call(&state, request).await.unwrap_err();
            assert_eq!(e.code, "commit_running");
            request = first(&repo, seal).await;
        }
        s.settle(commit_done(1)).await;
        let resp = call(&state, request).await.unwrap();
        assert_eq!(opened(&state, &resp), new);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_disk_waits_for_the_last_save_of_the_old_one() {
        use std::time::Duration;
        let other_disk = Some([0xd0; 32]);
        for (closed_ticket, closed_ago, waited) in [
            (other_disk, 5, 15),
            (other_disk, 21, 0),
            (Some(binding_hash(&ticket())), 5, 0),
        ] {
            let (mut state, repo, seal) = setup(None).await;
            let s = saving(&mut state, seal);
            s.boots(closed_ticket, closed_ago);
            let started = tokio::time::Instant::now();
            let mut tries = 0;
            let mut request = first(&repo, seal).await;
            while let Err(e) = call(&state, request).await {
                assert_eq!(e.code, "commit_running");
                tries += 1;
                request = first(&repo, seal).await;
            }
            let took = started.elapsed();
            assert!(
                took >= Duration::from_secs(waited) && took <= Duration::from_secs(waited + SAVES_WAIT.as_secs()),
                "{closed_ago}: {took:?} after {tries} tries"
            );
        }

        let (mut state, repo, seal) = setup(None).await;
        let s = saving(&mut state, seal);
        s.boots(other_disk, 3);
        let started = tokio::time::Instant::now();
        let ((), resp) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let last = AgentCommit::parse(&a_payload(seal, true)).unwrap();
                s.commits.submit(&last, THEN, Address::ZERO, Utc::now()).await.unwrap();
                tokio::time::sleep(Duration::from_secs(3)).await;
                s.settle(commit_done(8)).await;
            },
            async { call(&state, first(&repo, seal).await).await.unwrap() }
        );
        assert!(started.elapsed() <= Duration::from_secs(6), "{:?}", started.elapsed());
        assert_eq!(resp.commit_block, Some(8), "what it saved last is there");
        assert_eq!(resp.lost, None);

        let (mut state, repo, seal) = setup(None).await;
        let s = saving(&mut state, seal);
        s.boots(other_disk, 1);
        s.commits.no_more(seal, THEN, &serde_json::json!({"stored": {}})).await.unwrap();
        let started = tokio::time::Instant::now();
        call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO, "it has said that it saves nothing more");

        let (mut state, repo, seal) = setup(None).await;
        let s = saving(&mut state, seal);
        s.boots(other_disk, 1);
        let before = s.commits.known(seal).unwrap();
        s.commits.know(seal, KnownBoot { saving: None, ..before });
        let started = tokio::time::Instant::now();
        let mut request = first(&repo, seal).await;
        while let Err(e) = call(&state, request).await {
            assert_eq!(e.code, "commit_running");
            request = first(&repo, seal).await;
        }
        let took = started.elapsed();
        assert!(
            took >= Duration::from_secs(13) && took <= Duration::from_secs(15),
            "it saves by itself, and nobody hears when: {took:?}"
        );
        for (boots_ago, block) in [(30, Some(71)), (400, None)] {
            let (mut state, repo, seal) = setup(None).await;
            let s = saving(&mut state, seal);
            s.boots(other_disk, boots_ago);
            let before = s.commits.known(seal).unwrap();
            s.commits.know(seal, KnownBoot { saving: None, ..before });
            s.chain.updates.head.store(71, std::sync::atomic::Ordering::SeqCst);
            let store = s.commits.clone();
            *repo.on_bind.lock().unwrap() = Some(Box::new(move |seal| store.is_bound(seal, [1; 32])));
            for claim in ["the first", "one whose answer before was lost"] {
                let resp = call(&state, first(&repo, seal).await).await.unwrap();
                assert_eq!(resp.commit_block, block, "its own save may be in any block up to now, {boots_ago} s after its end: {claim}");
            }
        }

        let (mut state, repo, seal) = setup(None).await;
        let s = saving(&mut state, seal);
        s.boots(other_disk, 3);
        s.chain.updates.allowed.store(false, std::sync::atomic::Ordering::SeqCst);
        let started = tokio::time::Instant::now();
        call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO, "nobody saves through this attestor");
    }

    #[tokio::test]
    async fn a_sealed_that_saves_by_itself_is_not_taken_for_one_that_saves_through_us() {
        for knows in [false, true] {
            let (mut state, repo, seal) = setup(None).await;
            let s = saving(&mut state, seal);
            let chain = layered_chain(&mut state, &[SEALED]);
            chain.updates.allowed.store(true, std::sync::atomic::Ordering::SeqCst);
            let req = if knows {
                first_hybrid(&repo, seal, &hybrid_kem::KemKeyPair::generate()).await
            } else {
                first_layered(&repo, seal, SEALED).await
            };
            call(&state, req).await.unwrap();
            assert_eq!(*s.commits.told_to_save.lock().unwrap(), vec![seal; usize::from(knows)]);
            assert_eq!(*s.commits.starts_held_up.lock().unwrap(), [seal, seal], "before it binds the boot, and after");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_container_is_told_what_the_one_before_did_not_get_saved() {
        use attestor_shared::commits::{did_not_get_on_chain, ENDED_WITHOUT_A_WORD};
        let this_disk = binding_hash(&ticket());
        let word = serde_json::json!({"stored": {"memory/": [B256::repeat_byte(1)]}});
        let refused = did_not_get_on_chain("no_funds", false);
        for ((disk, left, says), commits) in [
            ([0xd0; 32], None, (Some(ENDED_WITHOUT_A_WORD.to_string()), None)),
            ([0xd0; 32], Some("no_funds"), (Some(refused), Some(word.clone()))),
            (this_disk, Some("no_funds"), (None, None)),
        ]
        .into_iter()
        .flat_map(|case| [(case.clone(), true), (case, false)])
        {
            let (mut state, repo, seal) = setup(None).await;
            let s = saving(&mut state, seal);
            s.boots(Some(disk), 40);
            if left.is_some() {
                s.commits.leave_word(seal, THEN, left).await.unwrap();
                s.commits.no_more(seal, THEN, &word).await.unwrap();
            }
            s.chain.updates.allowed.store(commits, std::sync::atomic::Ordering::SeqCst);
            let resp = call(&state, first(&repo, seal).await).await.unwrap();
            assert_eq!((resp.lost, resp.last_word), says, "the attestor sends commits: {commits}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_container_does_not_wait_for_a_save_that_its_own_disk_has() {
        for same_disk in [true, false] {
            let (mut state, repo, seal) = setup(None).await;
            let s = saving(&mut state, seal);
            let disk = if same_disk { binding_hash(&ticket()) } else { [0xd0; 32] };
            s.commits.know(
                seal,
                KnownBoot {
                    current: Some(THEN),
                    ticket: Some(disk),
                    ..Default::default()
                },
            );
            s.hand_in().await;
            let started = tokio::time::Instant::now();
            let answer = call(&state, first(&repo, seal).await).await;
            assert!(s.commits.is_open(seal).await.unwrap(), "it is carried out all the same");
            if same_disk {
                answer.unwrap();
                assert_eq!(started.elapsed(), std::time::Duration::ZERO);
            } else {
                assert_eq!(answer.unwrap_err().code, "commit_running");
                assert_eq!(started.elapsed(), SAVES_WAIT);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_agent_on_the_new_storage_does_not_start_where_nobody_may_save_for_it() {
        for (storage, starts) in [("0g-storage-v2", false), ("0g-storage-v1", true)] {
            let (mut state, repo, seal) = setup(None).await;
            let s = saving(&mut state, seal);
            s.chain.updates.allowed.store(false, std::sync::atomic::Ordering::SeqCst);
            s.chain.seed_idata(
                vec![attestor_shared::IntelligentData {
                    description: serde_json::json!({"role": "p", "storage_ptr": {"storage": storage}}).to_string(),
                    data_hash: B256::ZERO,
                }],
                vec![],
            );
            repo.set_agent_id(seal, alloy::primitives::U256::from(1)).await.unwrap();
            repo.boot_authorizations.lock().unwrap().get_mut(&seal).unwrap().owner = Some(
                attestor_shared::ChainClient::owner_of(s.chain.as_ref(), alloy::primitives::U256::from(1))
                    .await
                    .unwrap(),
            );
            let answer = call(&state, first(&repo, seal).await).await;
            if starts {
                let resp = answer.unwrap();
                assert_eq!((resp.commits, resp.encrypted_storage), (None, None));
                continue;
            }
            let e = answer.unwrap_err();
            assert_eq!((e.status, e.code), (StatusCode::SERVICE_UNAVAILABLE, "commits_off"));
            assert_eq!(reasons(&repo, seal).await, [Some(e.message.clone()), Some(e.message)]);
        }
    }

    /// Decrypt the settings document the handler sealed to the container.
    fn opened(state: &AppState, resp: &ProvisionResponse) -> serde_json::Value {
        let ct = resp
            .encrypted_settings
            .as_ref()
            .expect("a configured agent gets a document");
        serde_json::from_slice(&decrypt(state, ct, CONTAINER_PRIV)).unwrap()
    }

    fn token(state: &AppState, resp: &ProvisionResponse, private: [u8; 32]) -> String {
        let packet: serde_json::Value =
            serde_json::from_slice(&decrypt(state, &resp.encrypted_status_binding, private))
                .unwrap();
        assert_eq!(packet.as_object().unwrap().len(), 1, "token only, no MAC");
        packet["token"].as_str().unwrap().to_owned()
    }

    // ── v3 certificate: first boot, later boots ───────────────────────────

    async fn write_runtime_operator(
        state: &AppState,
        seal: B256,
        owner: &PrivateKeySigner,
        operator: Option<Address>,
        base_version: i64,
    ) {
        use base64::Engine;
        let checkpoint = if operator.is_some() {
            Some(state.chain.operator_checkpoint().await.unwrap())
        } else {
            None
        };
        let canonical = serde_json::json!({
            "domain": "AgenticID.Operator.v1",
            "chain_id": state.cfg.chain_id,
            "contract": state.cfg.agentic_id_addr,
            "seal_id": seal,
            "owner": owner.address(),
            "operator": operator,
            "base_version": base_version,
            "allow_recreate": false,
            "expires_at": 0,
            "issued_at": Utc::now().timestamp(),
            "checkpoint": checkpoint,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap();
        let signature = owner
            .sign_hash_sync(&B256::from(attestor_shared::sandbox::eip191_digest(&bytes)))
            .unwrap();
        let request = serde_json::from_value(serde_json::json!({
            "seal_id": seal,
            "signed_message_b64": base64::engine::general_purpose::STANDARD.encode(&bytes),
            "signature": format!("0x{}", hex::encode(signature.as_bytes())),
        }))
        .unwrap();
        super::super::operator::handle_set(State(state.clone()), Json(request))
            .await
            .unwrap();
    }

    async fn operator_setup() -> (
        AppState,
        Arc<InMemoryDeploymentRepo>,
        B256,
        PrivateKeySigner,
        Address,
    ) {
        let (mut state, repo, seal) = setup(None).await;
        let owner = PrivateKeySigner::random();
        let operator = PrivateKeySigner::random().address();
        let chain = Arc::new(MockChain::new());
        chain.set_owner_of(owner.address());
        state.chain = chain;
        let mut d = repo.get(seal).await.unwrap().unwrap();
        d.owner = owner.address();
        d.agent_id = Some(alloy::primitives::U256::from(7));
        d.framework = Some("openclaw".into());
        repo.seed(d);
        write_runtime_operator(&state, seal, &owner, Some(operator), 0).await;
        let generation = repo
            .prepare_operator_boot(
                seal,
                Some(binding_hash(&ticket())),
                owner.address(),
                operator,
                1,
            )
            .await
            .unwrap()
            .unwrap();
        assert!(repo
            .bind_runtime_sandbox(
                seal,
                "operator-runtime".into(),
                generation,
                Some(pubkey(CONTAINER_PRIV))
            )
            .await
            .unwrap());
        repo.set_container_stage(
            seal,
            StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
        )
        .await
        .unwrap();
        (state, repo, seal, owner, operator)
    }









    #[tokio::test]
    async fn delegated_v3_provision_keeps_nft_owner_and_container_proof() {
        let (state, repo, seal, owner, operator) = operator_setup().await;
        let auth = repo.boot_authorization(seal).await.unwrap().unwrap();
        assert_eq!(auth.owner, Some(owner.address()));
        assert_eq!(auth.operator, Some(operator));
        assert_ne!(auth.owner, auth.operator);
        let response = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(
            decrypt(&state, &response.encrypted_agent_seal_priv, CONTAINER_PRIV),
            state.crypto.derive_agent_seal(seal).await.unwrap().priv_key,
        );
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_some());
    }

    #[tokio::test]
    async fn accepted_operator_boot_can_provision_after_historical_state_is_pruned() {
        let (mut state, repo, seal, owner, _) = operator_setup().await;
        let chain = Arc::new(MockChain::new());
        chain.set_owner_of(owner.address());
        chain.set_checkpoint_owner_failure(true);
        chain.set_operator_checkpoint_failure(true);
        state.chain = chain;
        let response = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(
            decrypt(&state, &response.encrypted_agent_seal_priv, CONTAINER_PRIV),
            state.crypto.derive_agent_seal(seal).await.unwrap().priv_key,
        );
        call(&state, later(&repo, seal).await).await.unwrap();
    }

    #[tokio::test]
    async fn revoked_operator_cannot_renew_v3_provisioning() {
        let (state, repo, seal, owner, _) = operator_setup().await;
        call(&state, first(&repo, seal).await).await.unwrap();
        let old_request = later(&repo, seal).await;
        write_runtime_operator(&state, seal, &owner, None, 1).await;
        assert_eq!(
            call(&state, old_request).await.unwrap_err().status,
            StatusCode::FORBIDDEN
        );
        assert!(repo.get(seal).await.unwrap().unwrap().sandbox_id.is_none());
        assert!(
            !repo
                .boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
    }

    #[tokio::test]
    async fn operator_ticket_cannot_provision_a_different_v3_certified_container() {
        let (state, repo, seal, _, _) = operator_setup().await;
        let other_private = [0x59; 32]; // privacy-check: allow
        let other = request(
            &repo,
            seal,
            other_private,
            Some(certificate(seal, other_private)),
        )
        .await;
        let error = call(&state, other).await.unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(error
            .message
            .contains("not for the sandbox this attestor created"));
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_none());
    }

    #[tokio::test]
    async fn a_provision_survives_a_transfer_block_read_failure() {
        let (state, repo, seal) = setup(None).await;
        state.credentials.set_epoch(seal, 5).await.unwrap();
        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        let body = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            body["owner_since"],
            serde_json::json!(null),
            "owner_since is null when the block read fails, so no record is refused for it"
        );
    }

    #[tokio::test]
    async fn first_boot_records_the_certificate_and_later_boots_need_none() {
        let (state, repo, seal) = setup(None).await;
        assert!(certificate_required(&state, seal).await);

        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        let key = decrypt(&state, &resp.encrypted_agent_seal_priv, CONTAINER_PRIV);
        assert_eq!(
            key,
            state.crypto.derive_agent_seal(seal).await.unwrap().priv_key
        );
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.is_provisioned());
        assert_eq!(
            d.container_record,
            Some(ContainerRecord {
                pubkey: pubkey(CONTAINER_PRIV).into(),
                image_hash: B256::from(IMAGE),
                provider: identity().instance(),
            })
        );
        let first_token = token(&state, &resp, CONTAINER_PRIV);
        assert!(status::is_status_token(&first_token));
        assert_eq!(
            repo.status_bindings.lock().unwrap()[&seal],
            binding_hash(&first_token)
        );
        assert!(!certificate_required(&state, seal).await);

        // A restart of the same container: no certificate, recorded key.
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        let next_token = token(&state, &resp, CONTAINER_PRIV);
        assert_ne!(next_token, first_token, "every boot gets a fresh token");
        assert_eq!(
            repo.status_bindings.lock().unwrap()[&seal],
            binding_hash(&next_token)
        );
    }

    #[tokio::test]
    async fn a_container_whose_deploy_failed_is_refused() {
        for track in ["storage", "mint"] {
            let (state, repo, seal) = setup(None).await;
            let request = first(&repo, seal).await;
            let failed = StageStatus::Failed {
                at: chrono::Utc::now(),
                reason: "mint reverted".into(),
            };
            if track == "storage" {
                repo.set_storage_stage(seal, failed).await.unwrap();
            } else {
                repo.set_mint_stage(seal, failed).await.unwrap();
            }
            let error = call(&state, request).await.unwrap_err();
            assert_eq!(error.status, StatusCode::FORBIDDEN, "{track}");
            let d = repo.get(seal).await.unwrap().unwrap();
            assert_eq!(d.sandbox_id, None, "{track}");
            assert!(d.container_record.is_none(), "{track}");
        }
    }

    #[tokio::test]
    async fn a_row_of_an_earlier_release_whose_identity_failed_is_refused_and_stays_submitted() {
        for track in ["storage", "mint"] {
            let (state, repo, seal) = setup(None).await;
            let failed = StageStatus::Failed {
                at: chrono::Utc::now(),
                reason: "mint reverted".into(),
            };
            {
                let mut rows = repo.by_seal.lock().unwrap();
                let d = rows.get_mut(&seal).unwrap();
                if track == "storage" {
                    d.storage_stage = failed;
                } else {
                    d.mint_stage = failed;
                }
            }
            let error = call(&state, first(&repo, seal).await).await.unwrap_err();
            assert_eq!(error.status, StatusCode::CONFLICT, "{track}");
            assert_eq!(error.message, "identity_failed", "{track}");
            let d = repo.get(seal).await.unwrap().unwrap();
            assert!(
                matches!(d.container_stage, StageStatus::Submitted { .. }),
                "{track}: {:?}",
                d.container_stage
            );
            assert!(d.container_record.is_none(), "{track}");
        }
    }

    struct IdentityFailsMeanwhile {
        inner: Arc<ConfigurableSandbox>,
        repo: Arc<InMemoryDeploymentRepo>,
        seal: B256,
    }

    #[async_trait::async_trait]
    impl attestor_shared::SandboxClient for IdentityFailsMeanwhile {
        async fn authenticated_service_identity(
            &self,
            sandbox_id: &str,
        ) -> anyhow::Result<Option<SandboxServiceIdentity>> {
            self.repo
                .set_storage_stage(
                    self.seal,
                    StageStatus::Failed {
                        at: Utc::now(),
                        reason: "upload[0]: timed out".into(),
                    },
                )
                .await?;
            self.inner.authenticated_service_identity(sandbox_id).await
        }
        async fn create(
            &self,
            seal: B256,
            envelope: &attestor_shared::SandboxEnvelope,
            ticket: Option<&str>,
        ) -> anyhow::Result<attestor_shared::SandboxCreateResponse> {
            self.inner.create(seal, envelope, ticket).await
        }
        async fn start(
            &self,
            seal: B256,
            envelope: &attestor_shared::SandboxEnvelope,
        ) -> anyhow::Result<()> {
            self.inner.start(seal, envelope).await
        }
        async fn stop(
            &self,
            seal: B256,
            envelope: &attestor_shared::SandboxEnvelope,
        ) -> anyhow::Result<()> {
            self.inner.stop(seal, envelope).await
        }
        async fn admin_delete(&self, sandbox: &str) -> anyhow::Result<()> {
            self.inner.admin_delete(sandbox).await
        }
        async fn get_sandbox(
            &self,
            sandbox: &str,
        ) -> anyhow::Result<Option<attestor_shared::SandboxInfo>> {
            self.inner.get_sandbox(sandbox).await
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
            envelope: &attestor_shared::SandboxEnvelope,
            body: Option<&str>,
            revoke: bool,
        ) -> anyhow::Result<(u16, String)> {
            self.inner.relay_grant(envelope, body, revoke).await
        }
        async fn start_as_app(&self, seal: B256, sandbox: &str) -> anyhow::Result<()> {
            self.inner.start_as_app(seal, sandbox).await
        }
        async fn stop_as_app(&self, seal: B256, sandbox: &str) -> anyhow::Result<()> {
            self.inner.stop_as_app(seal, sandbox).await
        }
    }

    #[tokio::test]
    async fn a_container_whose_deploy_fails_during_its_provision_gets_no_key() {
        let (mut state, repo, seal) = setup(None).await;
        {
            let mut rows = repo.by_seal.lock().unwrap();
            let d = rows.get_mut(&seal).unwrap();
            d.provision_deadline = Some(Utc::now() + chrono::Duration::minutes(5));
        }
        repo.set_container_warning(
            seal,
            "identity failed and the sandbox could not be deleted or stopped".into(),
            Utc::now(),
        )
        .await
        .unwrap();
        let inner = Arc::new(ConfigurableSandbox::new());
        *inner.authenticated_identity.lock().unwrap() = Some(identity());
        state.sandbox = Arc::new(IdentityFailsMeanwhile {
            inner,
            repo: repo.clone(),
            seal,
        });
        let res = call(&state, first(&repo, seal).await).await;
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(res.is_err());
        assert!(d.container_record.is_none());
        assert_eq!(d.sandbox_id, None);
    }

    #[tokio::test]
    async fn no_record_and_no_certificate_is_409_certificate_required() {
        let (state, repo, seal) = setup(None).await;
        let error = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(error.message, "certificate_required");
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_none());
    }

    #[tokio::test]
    async fn a_retried_first_provision_with_the_recorded_key_is_a_later_boot() {
        let (state, repo, seal) = setup(None).await;
        let original = first(&repo, seal).await;
        call(&state, original.clone()).await.unwrap();
        // The response was lost; sealed resends the same certificate with a
        // newer attempt.
        let retry = request(&repo, seal, CONTAINER_PRIV, original.certificate).await;
        call(&state, retry).await.unwrap();
    }

    #[tokio::test]
    async fn a_sandbox_given_back_after_a_refused_reset_provisions_again() {
        let (state, repo, seal) = setup(None).await;
        call(&state, first(&repo, seal).await).await.unwrap();
        let old = repo.boot_authorization(seal).await.unwrap().unwrap();
        let owner = old.owner.unwrap();
        // A reset that nobody took: its ticket, then the old one again.
        let failed = repo
            .prepare_status_boot(seal, Some([8; 32]), owner)
            .await
            .unwrap()
            .unwrap();
        assert!(repo
            .give_back_boot(seal, failed, &old, "reset refused: no taker")
            .await
            .unwrap());
        let refused = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "nobody has started it yet"
        );

        repo.prepare_status_boot(seal, None, owner)
            .await
            .unwrap()
            .unwrap();
        repo.set_container_stage(
            seal,
            StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
        )
        .await
        .unwrap();
        assert!(certificate_required(&state, seal).await);
        let first = first(&repo, seal).await;
        call(&state, first).await.unwrap();
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_some());
    }

    #[tokio::test]
    async fn another_container_key_is_rejected_once_a_record_exists() {
        let (state, repo, seal) = setup(None).await;
        call(&state, first(&repo, seal).await).await.unwrap();
        let recorded = repo.get(seal).await.unwrap().unwrap().container_record;

        let other = request(
            &repo,
            seal,
            OTHER_CONTAINER_PRIV,
            Some(certificate(seal, OTHER_CONTAINER_PRIV)),
        )
        .await;
        let error = call(&state, other).await.unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(
            error.message,
            "container key differs from record; reset required"
        );
        // Without a certificate, the other key cannot sign as the recorded one.
        let other = request(&repo, seal, OTHER_CONTAINER_PRIV, None).await;
        let error = call(&state, other).await.unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().container_record,
            recorded
        );
    }

    #[tokio::test]
    async fn a_changed_provider_instance_requires_reset() {
        let (mut state, repo, seal) = setup(None).await;
        call(&state, first(&repo, seal).await).await.unwrap();
        let rotations: [fn(&mut SandboxServiceIdentity); 3] = [
            |i| i.registered_at += 1,
            |i| i.provider = Address::repeat_byte(0x99),
            |i| i.app_id.push('x'),
        ];
        for rotate in rotations {
            let mut next = identity();
            rotate(&mut next);
            set_identity(&mut state, next);
            let error = call(&state, later(&repo, seal).await).await.unwrap_err();
            assert_eq!(error.status, StatusCode::FORBIDDEN);
            assert_eq!(
                error.message,
                "provider instance no longer trusted; reset required"
            );
        }
        // Discovery being down is not a verdict on the instance.
        let sandbox = Arc::new(ConfigurableSandbox::new());
        sandbox
            .identity_fails
            .store(true, std::sync::atomic::Ordering::SeqCst);
        state.sandbox = sandbox;
        let error = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_some());
    }

    fn instance(app_id: &str, key: u8) -> (PrivateKeySigner, SandboxServiceIdentity) {
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(key)).unwrap();
        let instance = SandboxServiceIdentity {
            provider: key.address(),
            app_id: app_id.into(),
            ..identity()
        };
        (key, instance)
    }

    /// The agent's sandbox was ordered through the broker and placed at `prov-a`.
    async fn place(state: &mut AppState, seal: B256) -> (Arc<MockProviders>, Arc<ConfigurableSandbox>) {
        let providers = MockProviders::new();
        for (app, key) in [("prov-a", 0x5a), ("prov-b", 0x5b)] {
            providers.issuers.lock().unwrap().insert(app.into(), instance(app, key).1);
        }
        let placements = Arc::new(InMemoryPlacementRepo::default());
        placements
            .record(&Placement {
                sandbox_id: "sb-1".into(),
                broker_app_id: BROKER_APP.into(),
                seal_id: seal,
                payer: Address::repeat_byte(0x77),
                provider_app_id: "prov-a".into(),
                preview_urls: Default::default(),
                hourly_micros: None,
                stopped_hourly_micros: None,
            })
            .await
            .unwrap();
        let deposit = Arc::new(ConfigurableSandbox::new());
        *deposit.authenticated_identity.lock().unwrap() = Some(instance("deposit", 0x5d).1);
        state.sandbox = Arc::new(SandboxWays::new(
            deposit.clone(),
            Some((BROKER_APP.into(), account_way(MockBroker::new(), providers.clone()))),
            placements,
            InMemorySpentEnvelopes::new(),
        ));
        (providers, deposit)
    }

    async fn first_from(
        repo: &InMemoryDeploymentRepo,
        seal: B256,
        key: &PrivateKeySigner,
        issuer: &SandboxServiceIdentity,
    ) -> ProvisionRequest {
        let now = Utc::now().timestamp() as u64;
        let certificate = signed_certificate(
            key,
            issuer,
            seal,
            &pubkey(CONTAINER_PRIV),
            B256::from(IMAGE),
            now,
        );
        request(repo, seal, CONTAINER_PRIV, Some(certificate)).await
    }

    #[tokio::test]
    async fn a_placed_container_is_certified_only_by_the_provider_it_was_placed_at() {
        let (a, b, d) = (instance("prov-a", 0x5a), instance("prov-b", 0x5b), instance("deposit", 0x5d));
        for (whose, key, issuer) in [
            ("another provider of the broker", &b.0, &b.1),
            ("the deposit provider", &d.0, &d.1),
            ("another provider in its name", &b.0, &a.1),
        ] {
            let (mut state, repo, seal) = setup(None).await;
            place(&mut state, seal).await;
            let error = call(&state, first_from(&repo, seal, key, issuer).await)
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::UNAUTHORIZED, "{whose}: {}", error.message);
        }
        let (mut state, repo, seal) = setup(None).await;
        place(&mut state, seal).await;
        call(&state, first_from(&repo, seal, &a.0, &a.1).await).await.unwrap();
    }

    #[tokio::test]
    async fn a_later_boot_is_held_to_the_provider_it_was_placed_at() {
        let (mut state, repo, seal) = setup(None).await;
        let (providers, deposit) = place(&mut state, seal).await;
        let (key, issuer) = instance("prov-a", 0x5a);
        call(&state, first_from(&repo, seal, &key, &issuer).await).await.unwrap();

        *deposit.authenticated_identity.lock().unwrap() = Some(instance("deposit", 0x5e).1);
        call(&state, later(&repo, seal).await).await.unwrap();

        providers.down.store(true, std::sync::atomic::Ordering::SeqCst);
        let error = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        providers.down.store(false, std::sync::atomic::Ordering::SeqCst);

        let mut again = issuer.clone();
        again.registered_at += 1;
        providers.issuers.lock().unwrap().insert("prov-a".into(), again);
        let error = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(
            error.message,
            "provider instance no longer trusted; reset required"
        );
    }

    #[tokio::test]
    async fn an_image_removed_from_the_allowlist_requires_reset() {
        let (mut state, repo, seal) = setup(None).await;
        call(&state, first(&repo, seal).await).await.unwrap();
        let chain = Arc::new(MockChain::new());
        chain.set_valid_framework(false);
        state.chain = chain;
        let error = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            error.message,
            "recorded image_hash not in validFrameworkHashes: the image was retired; reset required"
        );
    }

    #[tokio::test]
    async fn a_first_certificate_for_an_unlisted_image_is_rejected() {
        let (mut state, repo, seal) = setup(None).await;
        let chain = Arc::new(MockChain::new());
        chain.set_valid_framework(false);
        state.chain = chain;
        let error = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(error
            .message
            .contains("image_hash not in validFrameworkHashes"));
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_none());
    }

    #[tokio::test]
    async fn certificate_scope_signer_window_and_container_proof_are_checked() {
        let (state, repo, seal) = setup(None).await;
        let ticket_issued_at = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .unwrap()
            .ticket_issued_at
            .unwrap();
        let scope_mutations: [fn(&mut SandboxServiceIdentity); 4] = [
            |i| i.chain_id += 1,
            |i| i.registry_address = Address::repeat_byte(0x66),
            |i| i.app_id.push(' '),
            |i| i.registered_at += 1,
        ];
        let mut cases: Vec<(&str, ProvisionRequest, StatusCode)> = Vec::new();
        for mutate in scope_mutations {
            let mut scope = identity();
            mutate(&mut scope);
            let cert = signed_certificate(
                &provider_key(),
                &scope,
                seal,
                &pubkey(CONTAINER_PRIV),
                B256::from(IMAGE),
                Utc::now().timestamp() as u64,
            );
            cases.push((
                "scope",
                request(&repo, seal, CONTAINER_PRIV, Some(cert)).await,
                StatusCode::UNAUTHORIZED,
            ));
        }
        let foreign = signed_certificate(
            &PrivateKeySigner::from_bytes(&B256::repeat_byte(0x77)).unwrap(),
            &identity(),
            seal,
            &pubkey(CONTAINER_PRIV),
            B256::from(IMAGE),
            Utc::now().timestamp() as u64,
        );
        cases.push((
            "signer",
            request(&repo, seal, CONTAINER_PRIV, Some(foreign)).await,
            StatusCode::UNAUTHORIZED,
        ));
        // The future edge is checked against the clock when the request is
        // handled, which may be a second or more after the cases are built.
        for issued_at in [ticket_issued_at - 301, Utc::now().timestamp() + 360] {
            cases.push((
                "window",
                request(
                    &repo,
                    seal,
                    CONTAINER_PRIV,
                    Some(certificate_at(seal, CONTAINER_PRIV, issued_at)),
                )
                .await,
                StatusCode::UNAUTHORIZED,
            ));
        }
        cases.push((
            "seal_id",
            request(
                &repo,
                seal,
                CONTAINER_PRIV,
                Some(certificate(B256::repeat_byte(0x88), CONTAINER_PRIV)),
            )
            .await,
            StatusCode::BAD_REQUEST,
        ));
        let mut v2 = certificate(seal, CONTAINER_PRIV);
        v2.version = 2;
        cases.push((
            "version",
            request(&repo, seal, CONTAINER_PRIV, Some(v2)).await,
            StatusCode::BAD_REQUEST,
        ));
        cases.push((
            "container proof",
            request(
                &repo,
                seal,
                OTHER_CONTAINER_PRIV,
                Some(certificate(seal, CONTAINER_PRIV)),
            )
            .await,
            StatusCode::UNAUTHORIZED,
        ));
        for (name, req, status) in cases {
            let error = call(&state, req).await.unwrap_err();
            assert_eq!(error.status, status, "{name}: {}", error.message);
            let d = repo.get(seal).await.unwrap().unwrap();
            assert!(d.container_record.is_none(), "{name} recorded a container");
            assert!(!repo.status_bindings.lock().unwrap().contains_key(&seal));
        }
        // The window's edges are inclusive.
        let edge = certificate_at(seal, CONTAINER_PRIV, ticket_issued_at - 300);
        call(
            &state,
            request(&repo, seal, CONTAINER_PRIV, Some(edge)).await,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_new_ticket_requires_a_new_certificate() {
        let (state, repo, seal) = setup(None).await;
        call(&state, first(&repo, seal).await).await.unwrap();
        // Owner-authorized recreate: new ticket, new container.
        repo.prepare_status_boot(seal, Some(binding_hash(&ticket())), Address::ZERO)
            .await
            .unwrap();
        repo.set_sandbox_id(seal, "sb-2".into(), Some(pubkey(OTHER_CONTAINER_PRIV)))
            .await
            .unwrap();
        assert!(certificate_required(&state, seal).await);
        let error = call(&state, later(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.message, "certificate_required");
        let resp = call(
            &state,
            request(
                &repo,
                seal,
                OTHER_CONTAINER_PRIV,
                Some(certificate(seal, OTHER_CONTAINER_PRIV)),
            )
            .await,
        )
        .await
        .unwrap();
        assert!(!token(&state, &resp, OTHER_CONTAINER_PRIV).is_empty());
        assert_eq!(
            repo.get(seal)
                .await
                .unwrap()
                .unwrap()
                .container_record
                .unwrap()
                .pubkey
                .as_ref(),
            &pubkey(OTHER_CONTAINER_PRIV)[..]
        );
    }

    #[tokio::test]
    async fn a_first_provision_must_come_from_the_sandbox_this_attestor_created() {
        // A provider-certified container for this seal that holds the ticket
        // but is not the one this attestor's create made (a sealed sandbox
        // created at the provider directly): refused, nothing recorded.
        let (state, repo, seal) = setup(None).await;
        let error = call(
            &state,
            request(
                &repo,
                seal,
                OTHER_CONTAINER_PRIV,
                Some(certificate(seal, OTHER_CONTAINER_PRIV)),
            )
            .await,
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(error
            .message
            .contains("not for the sandbox this attestor created"));
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.container_record.is_none());
        assert!(!repo.status_bindings.lock().unwrap().contains_key(&seal));

        // A create whose response carried no certificate has nothing to
        // bind the first provision to.
        let (state, repo, seal) = setup(None).await;
        repo.set_sandbox_id(seal, "sb-1".into(), None)
            .await
            .unwrap();
        let error = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        assert!(error.message.contains("no container key"));
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .container_record
            .is_none());

        // A resume keeps the bound key: the same container provisions again.
        let (state, repo, seal) = setup(None).await;
        call(&state, first(&repo, seal).await).await.unwrap();
        repo.prepare_status_boot(seal, None, Address::ZERO)
            .await
            .unwrap();
        assert_eq!(
            repo.boot_authorization(seal)
                .await
                .unwrap()
                .unwrap()
                .container_pubkey,
            Some(pubkey(CONTAINER_PRIV))
        );
        call(&state, later(&repo, seal).await).await.unwrap();
    }

    #[tokio::test]
    async fn owner_create_fences_old_tickets_replays_and_claim_tampering() {
        let (state, repo, seal) = setup(Some(serde_json::json!({"model":"m"}))).await;
        let old = first(&repo, seal).await;
        call(&state, old.clone()).await.unwrap();
        // Even a replay of this exact successful boot cannot rotate its token.
        let old_hash = repo.status_bindings.lock().unwrap()[&seal];
        let replay = call(&state, old.clone()).await.unwrap_err();
        assert_eq!(replay.status, StatusCode::FORBIDDEN);
        assert_eq!(repo.status_bindings.lock().unwrap()[&seal], old_hash);

        let new_ticket = "22".repeat(32);
        repo.prepare_status_boot(seal, Some(binding_hash(&new_ticket)), Address::ZERO)
            .await
            .unwrap();
        repo.set_sandbox_id(
            seal,
            "new-sandbox".into(),
            Some(pubkey(OTHER_CONTAINER_PRIV)),
        )
        .await
        .unwrap();
        let mut new = request(
            &repo,
            seal,
            OTHER_CONTAINER_PRIV,
            Some(certificate(seal, OTHER_CONTAINER_PRIV)),
        )
        .await;
        new.boot_ticket = new_ticket.clone();
        sign_claim(&mut new, OTHER_CONTAINER_PRIV);
        let mut tampered = new.clone();
        tampered.boot_started_at += 1;
        assert_eq!(
            call(&state, tampered).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        call(&state, new.clone()).await.unwrap();
        let new_hash = repo.status_bindings.lock().unwrap()[&seal];
        // The old ticket is dead, even freshly signed.
        let mut stale = old;
        stale.boot_generation = new.boot_generation;
        stale.boot_started_at = new.boot_started_at + 1;
        sign_claim(&mut stale, CONTAINER_PRIV);
        assert_eq!(
            call(&state, stale).await.unwrap_err().status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(repo.status_bindings.lock().unwrap()[&seal], new_hash);
    }

    #[tokio::test]
    async fn a_stopped_container_waits_and_a_resume_needs_a_new_generation() {
        let (state, repo, seal) = setup(None).await;
        let old = first(&repo, seal).await;
        call(&state, old.clone()).await.unwrap();
        repo.set_container_stage(
            seal,
            StageStatus::Stopped {
                at: Utc::now(),
                reason: "user_stop".into(),
            },
        )
        .await
        .unwrap();
        assert!(challenge(
            State(state.clone()),
            axum::extract::Query(BootQuery { seal_id: seal })
        )
        .await
        .is_err());
        repo.prepare_status_boot(seal, None, Address::ZERO)
            .await
            .unwrap()
            .unwrap();
        // Resume keeps the container record.
        assert!(!certificate_required(&state, seal).await);
        let fresh = later(&repo, seal).await;
        assert_eq!(
            call(&state, fresh.clone()).await.unwrap_err().status,
            StatusCode::CONFLICT
        );
        repo.set_container_stage(
            seal,
            StageStatus::Submitted {
                tx_hash: None,
                at: Utc::now(),
            },
        )
        .await
        .unwrap();
        assert!(call(&state, old).await.is_err());
        call(&state, fresh).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_boot_waits_in_its_request_for_what_is_about_to_be_there() {
        use std::time::Duration;
        let (state, repo, seal) = setup(None).await;
        repo.prepare_status_boot(seal, Some(binding_hash(&ticket())), Address::ZERO)
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        let ((), answer) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                repo.set_sandbox_id(seal, "sb-2".into(), Some(pubkey(CONTAINER_PRIV))).await.unwrap();
            },
            async { call(&state, first(&repo, seal).await).await }
        );
        answer.unwrap();
        assert!(started.elapsed() < Duration::from_millis(2_300), "{:?}", started.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_has_not_heard_of_a_new_agent_is_asked_again() {
        use std::sync::atomic::Ordering;
        for (minted_ago, answer) in [(5, StatusCode::OK), (90, StatusCode::INTERNAL_SERVER_ERROR)] {
            let (mut state, repo, seal) = setup(None).await;
            repo.set_agent_id(seal, alloy::primitives::U256::from(7u64)).await.unwrap();
            repo.by_seal.lock().unwrap().get_mut(&seal).unwrap().mint_stage = StageStatus::Confirmed {
                at: Utc::now() - chrono::Duration::seconds(minted_ago),
            };
            let chain = Arc::new(MockChain::new());
            chain.owner_of_reverts_first.store(3, Ordering::SeqCst);
            state.chain = chain;
            let said = call(&state, first(&repo, seal).await).await;
            assert_eq!(said.map_or_else(|e| e.status, |_| StatusCode::OK), answer);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_boot_waits_for_the_model_key_it_was_told_of() {
        use std::time::Duration;
        async fn store_a_set(state: &AppState, seal: B256) {
            let (set, none) = (serde_json::json!({"set": {}}), serde_json::json!({}));
            state.credentials.put(seal, Address::from([0x44; 20]), 0, 0, set, none).await.unwrap();
        }
        let announce = |repo: Arc<InMemoryDeploymentRepo>, seal| async move {
            let until = attestor_shared::clock::now() + chrono::Duration::seconds(60);
            let awaited = attestor_shared::AwaitedFromOwner { credentials_until: Some(until), ..Default::default() };
            repo.await_from_owner(seal, awaited).await.unwrap();
        };

        let (state, repo, seal) = setup(None).await;
        announce(repo.clone(), seal).await;
        let settings = serde_json::json!({"model": "chosen meanwhile"});
        let started = tokio::time::Instant::now();
        let ((), resp) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                repo.set_settings(seal, settings.clone(), 0).await.unwrap();
                store_a_set(&state, seal).await;
            },
            async { call(&state, first(&repo, seal).await).await.unwrap() }
        );
        assert!(started.elapsed() < Duration::from_millis(3_300), "{:?}", started.elapsed());
        assert!(resp.encrypted_credentials.is_some());
        assert_eq!(opened(&state, &resp), settings, "what the owner wrote while the boot waited");

        let (state, repo, seal) = setup(None).await;
        announce(repo.clone(), seal).await;
        let started = tokio::time::Instant::now();
        let mut request = first(&repo, seal).await;
        let resp = loop {
            match call(&state, request).await {
                Ok(resp) => break resp,
                Err(e) => assert_eq!((e.status, e.code), (StatusCode::SERVICE_UNAVAILABLE, "credentials_awaited")),
            }
            request = first(&repo, seal).await;
        };
        assert!(resp.encrypted_credentials.is_none());
        let took = started.elapsed();
        assert!(took > Duration::from_secs(55) && took < Duration::from_secs(65), "it starts without: {took:?}");

        let (state, repo, seal) = setup(None).await;
        store_a_set(&state, seal).await;
        announce(repo.clone(), seal).await;
        let started = tokio::time::Instant::now();
        assert!(call(&state, first(&repo, seal).await).await.unwrap().encrypted_credentials.is_some());
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_boot_waits_for_the_storage_card_it_was_told_of() {
        use std::time::Duration;
        let announce = |repo: Arc<InMemoryDeploymentRepo>, seal| async move {
            let until = attestor_shared::clock::now() + chrono::Duration::seconds(20);
            let awaited = attestor_shared::AwaitedFromOwner { storage_card_until: Some(until), ..Default::default() };
            repo.await_from_owner(seal, awaited).await.unwrap();
        };
        let may_store = |state: &mut AppState, may: bool| {
            let chain = MockChain::new();
            chain.updates.allowed.store(may, std::sync::atomic::Ordering::SeqCst);
            state.chain = Arc::new(chain);
            let storage = MockAgentStorage::new();
            state.storage = storage.clone();
            storage
        };

        let (mut state, repo, seal) = setup(None).await;
        let storage = may_store(&mut state, true);
        announce(repo.clone(), seal).await;
        let started = tokio::time::Instant::now();
        let ((), resp) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_secs(4)).await;
                *storage.boot.lock().unwrap() = Some(some_storage());
            },
            async { call(&state, first(&repo, seal).await).await.unwrap() }
        );
        assert!(started.elapsed() < Duration::from_millis(4_600), "{:?}", started.elapsed());
        assert!(resp.encrypted_storage.is_some(), "its first run stores where the card pays");

        let (mut state, repo, seal) = setup(None).await;
        may_store(&mut state, true);
        announce(repo.clone(), seal).await;
        let started = tokio::time::Instant::now();
        let mut request = first(&repo, seal).await;
        let resp = loop {
            match call(&state, request).await {
                Ok(resp) => break resp,
                Err(e) => assert_eq!((e.status, e.code), (StatusCode::SERVICE_UNAVAILABLE, "storage_card_awaited")),
            }
            request = first(&repo, seal).await;
        };
        assert!(resp.encrypted_storage.is_none(), "a card that never comes keeps nobody from starting");
        let took = started.elapsed();
        assert!(took > Duration::from_secs(18) && took < Duration::from_secs(23), "{took:?}");

        let (mut state, repo, seal) = setup(None).await;
        may_store(&mut state, false);
        announce(repo.clone(), seal).await;
        let started = tokio::time::Instant::now();
        call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO, "nothing is stored there by an attestor that may not save");
    }

    #[tokio::test(start_paused = true)]
    async fn what_was_checked_before_a_long_wait_is_checked_again() {
        use std::time::Duration;
        type Change = fn(&MockChain);
        let retry = StatusCode::SERVICE_UNAVAILABLE;
        let changes: [(u64, Change, StatusCode); 6] = [
            (8, |_| (), StatusCode::OK),
            (8, |chain| chain.set_owner_of(Address::repeat_byte(0x99)), retry),
            (8, |chain| chain.set_valid_framework(false), retry),
            (8, |chain| chain.set_listed("sealed", SEALED, false), retry),
            (1, |_| (), StatusCode::OK),
            (0, |_| (), StatusCode::OK),
        ];
        for (after, change, answer) in changes {
            let (mut state, repo, seal) = setup(None).await;
            repo.set_agent_id(seal, alloy::primitives::U256::from(7u64)).await.unwrap();
            let chain = layered_chain(&mut state, &[SEALED]);
            let until = attestor_shared::clock::now() + chrono::Duration::seconds(60);
            let awaited = attestor_shared::AwaitedFromOwner { credentials_until: Some(until), ..Default::default() };
            repo.await_from_owner(seal, awaited).await.unwrap();
            let req = first_layered(&repo, seal, SEALED).await;
            let ((), said) = tokio::join!(
                async {
                    tokio::time::sleep(Duration::from_secs(after)).await;
                    change(&chain);
                    let (set, none) = (serde_json::json!({"set": {}}), serde_json::json!({}));
                    state.credentials.put(seal, Address::from([0x44; 20]), 0, 0, set, none).await.unwrap();
                },
                async { call(&state, req).await }
            );
            assert_eq!(said.map_or_else(|e| e.status, |_| StatusCode::OK), answer);
            assert_eq!(repo.status_bindings.lock().unwrap().contains_key(&seal), answer == StatusCode::OK);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_chain_is_asked_everything_at_once() {
        use std::time::Duration;
        let (mut state, repo, seal) = setup(None).await;
        repo.set_agent_id(seal, alloy::primitives::U256::from(7u64)).await.unwrap();
        let chain = layered_chain(&mut state, &[SEALED]);
        *chain.answers_after.lock().unwrap() = Duration::from_millis(200);
        let req = first_layered(&repo, seal, SEALED).await;
        let started = tokio::time::Instant::now();
        call(&state, req).await.unwrap();
        assert!(started.elapsed() <= Duration::from_millis(400), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_boot_is_told_its_owner_and_what_the_attestor_keeps_for_it() {
        use attestor_shared::first_data::{FirstData, FirstFile};
        let (state, repo, seal) = setup(None).await;
        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!((resp.owner, resp.first_data), (None, vec![]), "nobody owns it on chain yet");
        let source = B256::repeat_byte(0x5c);
        let file = |byte: u8| FirstFile {
            root: B256::repeat_byte(byte),
            content: vec![byte; 3].into(),
        };
        state.first_data.keep(source, &[file(1)]).await.unwrap();
        state.first_data.keep(seal, &[file(2)]).await.unwrap();
        state.first_data.keep(B256::repeat_byte(0x99), &[file(3)]).await.unwrap();
        repo.set_agent_id(seal, alloy::primitives::U256::from(7u64)).await.unwrap();
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!((resp.owner, resp.first_data), (Some(Address::ZERO), vec![file(2).root]));
        repo.by_seal.lock().unwrap().get_mut(&seal).unwrap().clone_params = Some(attestor_shared::CloneRetryParams {
            source_seal_id: source,
            name: "a clone".into(),
            description: String::new(),
            image: None,
            authorization: attestor_shared::JobCloneAuth::Owner,
            owner_signer: None,
        });
        let mut kept = call(&state, later(&repo, seal).await).await.unwrap().first_data;
        kept.sort();
        assert_eq!(kept, [file(1).root, file(2).root]);
        let of_the_source = B256::repeat_byte(0x99);
        let mut row = attestor_shared::mocks::deployment_fixture(source);
        row.clone_params = Some(attestor_shared::CloneRetryParams {
            source_seal_id: of_the_source,
            name: "the source is a clone too".into(),
            description: String::new(),
            image: None,
            authorization: attestor_shared::JobCloneAuth::Owner,
            owner_signer: None,
        });
        repo.seed(row);
        let mut kept = call(&state, later(&repo, seal).await).await.unwrap().first_data;
        kept.sort();
        assert_eq!(kept, [file(1).root, file(2).root, file(3).root]);

        use super::super::first_data::handle as get;
        use axum::extract::Path;
        use axum::response::IntoResponse;
        let answer = get(State(state.clone()), Path(format!("{:#x}", file(1).root))).await.unwrap().into_response();
        let body = axum::body::to_bytes(answer.into_body(), 100).await.unwrap();
        assert_eq!(body.as_ref(), [1, 1, 1]);
        for (root, status) in [(format!("{:#x}", B256::ZERO), StatusCode::NOT_FOUND), ("x".into(), StatusCode::BAD_REQUEST)] {
            let refused = get(State(state.clone()), Path(root)).await.map(|_| ()).unwrap_err();
            assert_eq!(refused.status, status);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn provision_waits_for_sandbox_bookkeeping() {
        let (state, repo, seal) = setup(None).await;
        repo.prepare_status_boot(seal, Some(binding_hash(&ticket())), Address::ZERO)
            .await
            .unwrap();
        let error = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert!(!repo.status_bindings.lock().unwrap().contains_key(&seal));
    }

    #[tokio::test]
    async fn a_reset_container_cannot_provision_or_spend_attempts() {
        // agentSeal_priv is derived from the seal_id, so a container that
        // outlived its bookkeeping must be stopped at the boot authorization:
        // otherwise a ghost rebooting in a loop spends the live container's
        // attempts and pushes it onto the fallback.
        let (state, repo, seal) = setup(Some(serde_json::json!({"model": "owners-choice"}))).await;
        let req = first(&repo, seal).await;
        repo.reset_container_track(seal, None).await.unwrap();
        let error = call(&state, req).await.unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(repo.get(seal).await.unwrap().unwrap().settings_attempts, 0);
    }

    #[tokio::test]
    async fn a_previous_owner_cannot_provision_after_transfer() {
        let (mut state, repo, seal) = setup(None).await;
        repo.set_agent_id(seal, alloy::primitives::U256::from(7u64))
            .await
            .unwrap();
        let chain = Arc::new(MockChain::new());
        chain.set_owner_of(Address::repeat_byte(0x99));
        state.chain = chain;
        let error = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_rejected_authorized_boot_is_recorded_and_nothing_is_deleted() {
        let (mut state, repo, seal) = setup(Some(serde_json::json!({"model":"current"}))).await;
        let sandbox = Arc::new(ConfigurableSandbox::new());
        *sandbox.authenticated_identity.lock().unwrap() = Some(identity());
        state.sandbox = sandbox.clone();
        let events = Arc::new(InMemoryEventBus::new());
        state.events = events.clone();
        repo.set_provision_deadline(
            seal,
            Some(Utc::now() + chrono::Duration::minutes(5)),
            None,
        )
            .await
            .unwrap();
        let mut req = first(&repo, seal).await;
        req.container_signature = Default::default();
        let error = call(&state, req).await.unwrap_err();
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        let after = repo.get(seal).await.unwrap().unwrap();
        assert!(
            matches!(after.container_stage, StageStatus::Submitted { .. }),
            "{:?}",
            after.container_stage
        );
        assert_eq!(
            after.last_provision_error.as_deref(),
            Some(error.message.as_str())
        );
        assert_eq!(
            after
                .container_status
                .as_ref()
                .and_then(|cs| cs.reason.clone()),
            Some(error.message.clone())
        );
        assert!(after.provision_deadline.is_some());
        assert!(after.container_record.is_none());
        assert!(
            matches!(
                events.events.lock().unwrap().as_slice(),
                [WsEvent::ContainerWarning { seal_id, reason }] if *seal_id == seal && *reason == error.message
            ),
            "{:?}",
            events.events.lock().unwrap()
        );
        assert_eq!(
            sandbox
                .admin_delete_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn a_permanent_v3_rejection_reaches_the_row() {
        let (mut state, repo, seal) = setup(None).await;
        let chain = Arc::new(MockChain::new());
        chain.set_valid_framework(false);
        state.chain = chain;
        call(&state, first(&repo, seal).await).await.unwrap_err();
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d
            .last_provision_error
            .as_deref()
            .is_some_and(|e| e.contains("image_hash not in validFrameworkHashes")));
        assert!(
            !matches!(d.container_stage, StageStatus::Failed { .. }),
            "{:?}",
            d.container_stage
        );
    }

    #[tokio::test]
    async fn a_repeated_refusal_publishes_one_warning_for_one_changed_sentence() {
        let (mut state, repo, seal) = setup(None).await;
        let chain = Arc::new(MockChain::new());
        chain.set_valid_framework(false);
        state.chain = chain;
        let events = Arc::new(InMemoryEventBus::new());
        state.events = events.clone();
        let first_error = call(&state, first(&repo, seal).await).await.unwrap_err();
        let second_error = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!(first_error.message, second_error.message);
        let warns: Vec<String> = events
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                WsEvent::ContainerWarning { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            warns,
            vec![first_error.message.clone()],
            "a repeated refusal publishes no second event while the stored sentence is unchanged"
        );
    }

    #[tokio::test]
    async fn an_accepted_boot_or_a_new_container_clears_the_recorded_rejection() {
        let (mut state, repo, seal) = setup(None).await;
        let chain = Arc::new(MockChain::new());
        chain.set_valid_framework(false);
        state.chain = chain.clone();
        let rejected =
            |d: Deployment| d.last_provision_error.is_some() && d.last_provision_error_at.is_some();
        call(&state, first(&repo, seal).await).await.unwrap_err();
        assert!(rejected(repo.get(seal).await.unwrap().unwrap()));
        // The image is allowlisted and the same container boots again: the
        // old rejection no longer describes the agent, so the console must
        // not keep showing its hint.
        chain.set_valid_framework(true);
        call(&state, first(&repo, seal).await).await.unwrap();
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.last_provision_error.is_none() && d.last_provision_error_at.is_none());

        // A rejection followed by a new container (a new ticket) is cleared
        // by the ticket, before the new container boots.
        repo.record_provision_error(seal, "container key differs from record".into(), true, None)
            .await
            .unwrap();
        assert!(rejected(repo.get(seal).await.unwrap().unwrap()));
        repo.prepare_status_boot(seal, Some(binding_hash(&ticket())), Address::ZERO)
            .await
            .unwrap();
        let d = repo.get(seal).await.unwrap().unwrap();
        assert!(d.last_provision_error.is_none() && d.last_provision_error_at.is_none());
    }

    #[tokio::test]
    async fn a_rejection_that_is_not_the_authorized_boot_records_nothing() {
        let (mut state, repo, seal) = setup(None).await;
        let events = Arc::new(InMemoryEventBus::new());
        state.events = events.clone();
        let before = repo.get(seal).await.unwrap().unwrap();
        // A stale attempt: not newer than the one already accepted.
        let req = first(&repo, seal).await;
        call(&state, req.clone()).await.unwrap();
        let error = call(&state, req).await.unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        // A wrong ticket.
        let mut req = later(&repo, seal).await;
        req.boot_ticket = "00".repeat(32);
        sign_claim(&mut req, CONTAINER_PRIV);
        call(&state, req).await.unwrap_err();
        let after = repo.get(seal).await.unwrap().unwrap();
        assert!(after.last_provision_error.is_none());
        assert_eq!(
            serde_json::to_value(&after.container_stage).unwrap(),
            serde_json::to_value(&before.container_stage).unwrap()
        );
        // A rejection recorded under a generation that is no longer the
        // enabled one (a reset or stop won the race) leaves the row alone.
        let generation = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .unwrap()
            .generation;
        assert!(!repo
            .record_provision_error(seal, "late".into(), true, Some(generation - 1))
            .await
            .unwrap());
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .last_provision_error
            .is_none());
        assert!(events.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn discovery_failure_or_expired_lease_is_retryable_without_container_deletion() {
        use std::sync::atomic::Ordering;
        for expired in [false, true] {
            let (mut state, repo, seal) = setup(None).await;
            let mut id = identity();
            if expired {
                id.expires_at = Utc::now().timestamp() - 1;
            }
            let sandbox = Arc::new(ConfigurableSandbox::new());
            *sandbox.authenticated_identity.lock().unwrap() = Some(id);
            sandbox.identity_fails.store(!expired, Ordering::SeqCst);
            state.sandbox = sandbox.clone();
            let error = call(&state, first(&repo, seal).await).await.unwrap_err();
            assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(sandbox.admin_delete_calls.load(Ordering::SeqCst), 0);
            let deployment = repo.get(seal).await.unwrap().unwrap();
            assert!(matches!(
                deployment.container_stage,
                StageStatus::Submitted { .. }
            ));
            assert_eq!(deployment.sandbox_id.as_deref(), Some("sb-1"));
        }
    }

    #[tokio::test]
    async fn an_unconfigured_mock_cannot_authorize_any_provider() {
        let (mut state, repo, seal) = setup(None).await;
        state.sandbox = Arc::new(attestor_shared::mocks::MockSandbox);
        let error = call(&state, first(&repo, seal).await).await.unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn malformed_bodies_and_legacy_fields_are_400() {
        use tower::ServiceExt;
        let (state, repo, seal) = setup(None).await;
        let good = serde_json::to_value(first(&repo, seal).await).unwrap();
        let mut legacy = good.clone();
        legacy["container_pubkey"] =
            serde_json::json!(format!("0x{}", hex::encode(pubkey(CONTAINER_PRIV))));
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove("boot_id");
        let mut short_ticket = good.clone();
        short_ticket["boot_ticket"] = serde_json::json!("11");
        for body in [legacy, missing, short_ticket, serde_json::json!("x")] {
            let response = crate::routes::router(state.clone())
                .oneshot(
                    axum::http::Request::post("/provision")
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        }
    }

    // ── Layered runtime: the sealed program in the claim ─────────────────

    const SEALED: B256 = B256::repeat_byte(0x55);

    /// A chain whose trust registry's sealed list holds `listed`.
    fn layered_chain(state: &mut AppState, listed: &[B256]) -> Arc<MockChain> {
        let chain = Arc::new(MockChain::new());
        for hash in listed {
            chain.set_listed("sealed", *hash, true);
        }
        state.chain = chain.clone();
        chain
    }

    async fn layered(state: &AppState, seal_id: B256) -> bool {
        challenge(
            State(state.clone()),
            axum::extract::Query(BootQuery { seal_id }),
        )
        .await
        .unwrap()
        .0["layered"]
            .as_bool()
            .unwrap()
    }

    /// A first-boot request that names `sealed` and signs ProvisionBoot.v2.
    async fn first_layered(
        repo: &InMemoryDeploymentRepo,
        seal: B256,
        sealed: B256,
    ) -> ProvisionRequest {
        let mut req = first(repo, seal).await;
        req.sealed_hash = Some(sealed);
        sign_claim(&mut req, CONTAINER_PRIV);
        req
    }

    #[tokio::test]
    async fn a_listed_sealed_program_is_provisioned() {
        let (mut state, repo, seal) = setup(None).await;
        layered_chain(&mut state, &[SEALED]);
        let resp = call(&state, first_layered(&repo, seal, SEALED).await)
            .await
            .unwrap();
        let key = decrypt(&state, &resp.encrypted_agent_seal_priv, CONTAINER_PRIV);
        assert_eq!(
            key,
            state.crypto.derive_agent_seal(seal).await.unwrap().priv_key
        );
    }

    /// A version taken off the list gets no key; sealed then moves to the
    /// newest listed one and claims again, so the agent is not taken offline.
    #[tokio::test]
    async fn an_unlisted_sealed_program_is_403_without_taking_the_agent_offline() {
        let (mut state, repo, seal) = setup(None).await;
        let events = Arc::new(InMemoryEventBus::new());
        state.events = events.clone();
        let chain = layered_chain(&mut state, &[]);
        let before = repo.get(seal).await.unwrap().unwrap();
        let error = call(&state, first_layered(&repo, seal, SEALED).await)
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert!(
            error
                .message
                .contains("not on the trust registry's sealed list"),
            "{}",
            error.message
        );
        let after = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(
            after.last_provision_error.as_deref(),
            Some(error.message.as_str())
        );
        assert_eq!(
            serde_json::to_value(&after.container_stage).unwrap(),
            serde_json::to_value(&before.container_stage).unwrap(),
            "the agent stays where it was"
        );
        assert!(
            events.events.lock().unwrap().is_empty(),
            "no ContainerFailed"
        );
        // The newest listed version claims under the same generation and is served.
        let newest = B256::repeat_byte(0x56);
        chain.set_listed("sealed", newest, true);
        call(&state, first_layered(&repo, seal, newest).await)
            .await
            .unwrap();
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .last_provision_error
            .is_none());
    }

    /// A layered claim with a one-time ML-KEM key (ProvisionBoot.v3).
    async fn first_hybrid(
        repo: &InMemoryDeploymentRepo,
        seal: B256,
        kem: &hybrid_kem::KemKeyPair,
    ) -> ProvisionRequest {
        let mut req = first_layered(repo, seal, SEALED).await;
        req.kem_public_key = Some(kem.public_key().to_vec().into());
        sign_claim(&mut req, CONTAINER_PRIV);
        req
    }

    #[tokio::test]
    async fn a_hybrid_claim_gets_every_payload_sealed_to_both_keys() {
        let doc = serde_json::json!({"model": "m"});
        for pq_keys in [false, true] {
            let (mut state, repo, seal) = setup(Some(doc.clone())).await;
            layered_chain(&mut state, &[SEALED])
                .updates
                .allowed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            state.cfg.pq_keys_enabled = pq_keys;
            state.cfg.pq_data_keys_enabled = true;
            let storage = attestor_shared::agent_storage::mocks::MockAgentStorage::new();
            *storage.boot.lock().unwrap() = Some(some_storage());
            state.storage = storage;
            let kem = hybrid_kem::KemKeyPair::generate();
            let resp = call(&state, first_hybrid(&repo, seal, &kem).await)
                .await
                .unwrap();
            let open = |context: &[u8], ct: &[u8]| {
                hybrid_kem::open(&CONTAINER_PRIV, &kem, context, ct).unwrap()
            };
            assert_eq!(
                open(
                    hybrid_kem::CONTEXT_PROVISION_AGENT_SEAL,
                    &resp.encrypted_agent_seal_priv
                ),
                state.crypto.derive_agent_seal(seal).await.unwrap().priv_key
            );
            assert_eq!(
                open(
                    hybrid_kem::CONTEXT_PROVISION_SETTINGS,
                    resp.encrypted_settings.as_ref().unwrap()
                ),
                serde_json::to_vec(&doc).unwrap()
            );
            assert_eq!(
                open(
                    hybrid_kem::CONTEXT_PROVISION_STORAGE,
                    resp.encrypted_storage.as_ref().unwrap()
                ),
                serde_json::to_vec(&some_storage()).unwrap()
            );
            assert!(open(
                hybrid_kem::CONTEXT_PROVISION_STATUS,
                &resp.encrypted_status_binding
            )
            .starts_with(b"{\"token\""));
            match &resp.encrypted_pq_root {
                Some(ct) => assert_eq!(
                    open(hybrid_kem::CONTEXT_PROVISION_PQ_ROOT, ct),
                    state.crypto.derive_pq_root(seal).await.unwrap()
                ),
                None => assert!(!pq_keys),
            }
            assert_eq!(resp.encrypted_pq_root.is_some(), pq_keys);
            assert_eq!(resp.hybrid_data_keys, pq_keys);
        }
    }

    /// Without an ML-KEM key in the claim the answer is ECIES as before, and
    /// the post-quantum root stays home even when it is on.
    #[tokio::test]
    async fn an_ecies_claim_never_gets_the_pq_root() {
        let (mut state, repo, seal) = setup(None).await;
        layered_chain(&mut state, &[SEALED]);
        state.cfg.pq_keys_enabled = true;
        state.cfg.pq_data_keys_enabled = true;
        let resp = call(&state, first_layered(&repo, seal, SEALED).await)
            .await
            .unwrap();
        assert!(resp.encrypted_pq_root.is_none());
        assert!(!resp.hybrid_data_keys);
        assert!(!hybrid_kem::is_hybrid(&resp.encrypted_agent_seal_priv));
    }

    #[tokio::test]
    async fn the_kem_key_is_part_of_the_signed_claim() {
        let (mut state, repo, seal) = setup(None).await;
        layered_chain(&mut state, &[SEALED]);
        let mut req = first_hybrid(&repo, seal, &hybrid_kem::KemKeyPair::generate()).await;
        // Signed for one key, sent with another.
        req.kem_public_key = Some(
            hybrid_kem::KemKeyPair::generate()
                .public_key()
                .to_vec()
                .into(),
        );
        assert_eq!(
            call(&state, req).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
        let mut req = first_hybrid(&repo, seal, &hybrid_kem::KemKeyPair::generate()).await;
        req.kem_public_key = Some(vec![0; 10].into());
        sign_claim(&mut req, CONTAINER_PRIV);
        assert_eq!(
            call(&state, req).await.unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn the_sealed_hash_is_part_of_the_signed_claim() {
        let (mut state, repo, seal) = setup(None).await;
        layered_chain(&mut state, &[SEALED, B256::repeat_byte(0x56)]);
        // Signed for one hash, sent with another.
        let mut req = first_layered(&repo, seal, SEALED).await;
        req.sealed_hash = Some(B256::repeat_byte(0x56));
        assert_eq!(
            call(&state, req).await.unwrap_err().status,
            StatusCode::UNAUTHORIZED
        );
    }

    /// An image without the loader claims with ProvisionBoot.v1 and no hash,
    /// and is served on a layered attestor too (`attestor_shared::legacy`).
    #[tokio::test]
    async fn a_claim_without_a_sealed_hash_still_provisions_on_a_layered_attestor() {
        let (mut state, repo, seal) = setup(None).await;
        layered_chain(&mut state, &[]);
        let req = first(&repo, seal).await;
        assert!(req.sealed_hash.is_none());
        call(&state, req).await.unwrap();
    }

    /// An unreadable trust registry is a 503 at the claim, which sealed
    /// retries. Discovery reads no chain and still answers `layered`: a
    /// loader image told `false` would claim without its sealed hash.
    #[tokio::test]
    async fn an_unreadable_trust_registry_is_503_at_the_claim() {
        let (mut state, repo, seal) = setup(None).await;
        let chain = layered_chain(&mut state, &[SEALED]);
        chain.set_trust_registry_failure(true);
        assert!(layered(&state, seal).await);
        let error = call(&state, first_layered(&repo, seal, SEALED).await)
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        // Readable again: the same claim is served.
        chain.set_trust_registry_failure(false);
        call(&state, first_layered(&repo, seal, SEALED).await)
            .await
            .unwrap();
    }

    // ── Settings delivery ─────────────────────────────────────────────────

    #[tokio::test]
    async fn settings_ride_provision_encrypted_to_the_container_key() {
        let doc = serde_json::json!({"provider": "0g-compute", "model": "gpt-oss-120b"});
        let (state, repo, seal) = setup(Some(doc.clone())).await;
        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), doc);
        assert!(!resp.encrypted_agent_seal_priv.is_empty());
        // The served version and the digest of the exact bytes are recorded
        // for /status confirmation.
        assert_eq!(
            repo.served_settings.lock().unwrap()[&seal],
            ServedSettings {
                version: 1,
                digest: status::settings_digest(&serde_json::to_vec(&doc).unwrap()),
            }
        );
    }

    #[tokio::test]
    async fn unconfigured_agent_gets_no_settings_field() {
        let (state, repo, seal) = setup(None).await;
        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert!(
            resp.encrypted_settings.is_none(),
            "the field is omitted, not an encrypted empty document"
        );
        // Serialized shape matters to the Go side, which tests for "".
        let json = serde_json::to_value(&resp).unwrap();
        assert!(json.get("encrypted_settings").is_none());
        assert!(json.get("encrypted_status_binding").is_some());
        assert!(!repo.served_settings.lock().unwrap().contains_key(&seal));
    }

    #[tokio::test]
    async fn boot_serves_the_owners_current_document() {
        // last_good is recovery material, not a read-time preference: what
        // the owner wrote last is what the next boot runs.
        let current = serde_json::json!({"model": "new"});
        let (state, repo, seal) = setup(Some(current.clone())).await;
        let generation = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .map(|a| a.generation);
        repo.note_settings_attempt(seal, 1, generation, None)
            .await
            .unwrap();
        repo.promote_settings_last_good(seal).await.unwrap();
        repo.set_settings(seal, serde_json::json!({"model": "newer"}), 1)
            .await
            .unwrap();

        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), serde_json::json!({"model": "newer"}));
        assert_eq!(
            repo.get(seal).await.unwrap().unwrap().settings_attempts,
            1,
            "the boot is counted against the unconfirmed document"
        );
    }

    #[tokio::test]
    async fn a_second_unconfirmed_boot_falls_back_to_the_last_known_good() {
        // The owner pushed a document that prevents startup. The first boot
        // gets it (it must, or it could never be confirmed); the container
        // dies and comes back. The second boot gets the document that last
        // worked instead, so the agent comes up rather than staying offline
        // forever — two adapters hard-fail startup without a usable model pin.
        let good = serde_json::json!({"model": "works"});
        let bad = serde_json::json!({"model": "does-not-start"});
        let (state, repo, seal) = setup(Some(good.clone())).await;
        let generation = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .map(|a| a.generation);
        repo.note_settings_attempt(seal, 1, generation, None)
            .await
            .unwrap();
        repo.promote_settings_last_good(seal).await.unwrap();
        repo.set_settings(seal, bad.clone(), 1).await.unwrap();

        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(
            opened(&state, &resp),
            bad,
            "the first boot after a push must get the new document"
        );
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!(
            opened(&state, &resp),
            good,
            "a container that keeps coming back without confirming gets the last one that worked"
        );
        // The fallback boot is recorded as served version 1, so its running
        // report cannot confirm version 2.
        assert_eq!(repo.served_settings.lock().unwrap()[&seal].version, 1);
        // The owner's document is NOT rewritten — it stays current, so the
        // next push rebases on it and a fixed environment picks it up again.
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.settings.as_ref(), Some(&bad));
        assert_eq!(d.settings_attempts, 2);
    }

    #[tokio::test]
    async fn pinned_sealed_handover_keeps_the_new_model_on_its_first_real_boot() {
        let old_binary = B256::repeat_byte(0x54);
        let new_binary = B256::repeat_byte(0x55);
        let old =
            serde_json::json!({"provider":"fixture","model":"a","versions":{"sealed":old_binary}});
        let new =
            serde_json::json!({"provider":"fixture","model":"b","versions":{"sealed":new_binary}});
        let (mut state, repo, seal) = setup(Some(old.clone())).await;
        layered_chain(&mut state, &[old_binary, new_binary]);
        let boot = first_layered(&repo, seal, old_binary).await;
        assert_eq!(opened(&state, &call(&state, boot).await.unwrap()), old);
        assert_eq!(
            repo.promote_settings_last_good(seal).await.unwrap(),
            Some(1)
        );

        for (version, from, to, doc) in [
            (1, old_binary, new_binary, &new),
            (2, new_binary, old_binary, &old),
        ] {
            repo.set_settings(seal, doc.clone(), version).await.unwrap();
            for binary in [from, to] {
                let mut req = later(&repo, seal).await;
                req.sealed_hash = Some(binary);
                sign_claim(&mut req, CONTAINER_PRIV);
                let response = call(&state, req.clone()).await.unwrap();
                assert_eq!(&opened(&state, &response), doc, "wrong model on {binary}");
                let retry = retried(&repo, req, CONTAINER_PRIV).await;
                assert_eq!(&opened(&state, &call(&state, retry).await.unwrap()), doc);
            }
            assert_eq!(repo.get(seal).await.unwrap().unwrap().settings_attempts, 1);
            if version == 1 {
                assert_eq!(
                    repo.promote_settings_last_good(seal).await.unwrap(),
                    Some(2)
                );
            }
        }
        // A crash of the selected binary really is another attempt.
        let mut crash = later(&repo, seal).await;
        crash.sealed_hash = Some(old_binary);
        sign_claim(&mut crash, CONTAINER_PRIV);
        assert_eq!(opened(&state, &call(&state, crash).await.unwrap()), new);
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .settings_fallback_active());
    }

    #[tokio::test]
    async fn a_retry_by_the_same_boot_is_the_same_settings_attempt() {
        // sealed retries /provision under one boot ID after a 5xx or a lost
        // response. That is still the first attempt: it must get the new
        // document again, not the fallback, or one dropped response would
        // revert the owner's change on every later boot.
        let good = serde_json::json!({"model": "works"});
        let new = serde_json::json!({"model": "new"});
        let (state, repo, seal) = setup(Some(good.clone())).await;
        let generation = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .map(|a| a.generation);
        repo.note_settings_attempt(seal, 1, generation, None)
            .await
            .unwrap();
        repo.promote_settings_last_good(seal).await.unwrap();
        repo.set_settings(seal, new.clone(), 1).await.unwrap();

        let req = first(&repo, seal).await;
        let resp = call(&state, req.clone()).await.unwrap();
        assert_eq!(opened(&state, &resp), new);
        // The response was lost; the same boot asks again.
        let resp = call(&state, retried(&repo, req, CONTAINER_PRIV).await)
            .await
            .unwrap();
        assert_eq!(
            opened(&state, &resp),
            new,
            "a same-boot retry gets the same document"
        );
        assert_eq!(repo.served_settings.lock().unwrap()[&seal].version, 2);
        assert_eq!(repo.get(seal).await.unwrap().unwrap().settings_attempts, 1);

        // A new boot is a second attempt and falls back.
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), good);
        assert_eq!(repo.get(seal).await.unwrap().unwrap().settings_attempts, 2);
    }

    #[tokio::test]
    async fn owner_recreate_retries_current_settings_without_rewriting_the_document() {
        let previous = serde_json::json!({"provider":"0g-compute","model":"old"});
        let current = serde_json::json!({"provider":"partner","model":"new"});
        let (state, repo, seal) = setup(Some(previous.clone())).await;
        let generation = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .map(|a| a.generation);
        repo.note_settings_attempt(seal, 1, generation, None)
            .await
            .unwrap();
        repo.promote_settings_last_good(seal).await.unwrap();
        repo.set_settings(seal, current.clone(), 1).await.unwrap();

        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), current);
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), previous);
        assert!(repo
            .get(seal)
            .await
            .unwrap()
            .unwrap()
            .settings_fallback_active());

        // The worker grants an owner-authorized fresh sandbox a new attempt.
        assert!(repo.retry_settings(seal, 2).await.unwrap());
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), current);
        let d = repo.get(seal).await.unwrap().unwrap();
        assert_eq!(d.settings_version, 2);
        assert_eq!(d.settings.as_ref(), Some(&current));
        assert_eq!(d.settings_last_good.as_ref(), Some(&previous));
        assert_eq!(d.settings_attempts, 1);

        // A successful retry can be confirmed instead of being stuck on A.
        assert_eq!(
            repo.promote_settings_last_good(seal).await.unwrap(),
            Some(2)
        );
        let resp = call(&state, later(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), current);
        assert!(!repo.retry_settings(seal, 2).await.unwrap());
    }

    #[tokio::test]
    async fn without_a_last_known_good_every_boot_gets_the_current_document() {
        // Nothing to fall back to: serving nothing would be strictly worse
        // than serving the document that might yet work.
        let doc = serde_json::json!({"model": "only-ever"});
        let (state, repo, seal) = setup(Some(doc.clone())).await;
        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), doc);
        for _ in 0..2 {
            let resp = call(&state, later(&repo, seal).await).await.unwrap();
            assert_eq!(opened(&state, &resp), doc);
        }
    }

    #[tokio::test]
    async fn a_confirmed_document_is_not_counted_as_an_attempt() {
        // Steady state: the agent restarts for reasons that have nothing to
        // do with its configuration, and the counter must not creep up until
        // a healthy agent is being handed a stale document.
        let doc = serde_json::json!({"model": "settled"});
        let (state, repo, seal) = setup(Some(doc.clone())).await;
        let generation = repo
            .boot_authorization(seal)
            .await
            .unwrap()
            .map(|a| a.generation);
        repo.note_settings_attempt(seal, 1, generation, None)
            .await
            .unwrap();
        repo.promote_settings_last_good(seal).await.unwrap();

        let resp = call(&state, first(&repo, seal).await).await.unwrap();
        assert_eq!(opened(&state, &resp), doc);
        for _ in 0..2 {
            let resp = call(&state, later(&repo, seal).await).await.unwrap();
            assert_eq!(opened(&state, &resp), doc);
        }
        assert_eq!(repo.get(seal).await.unwrap().unwrap().settings_attempts, 0);
    }
}
