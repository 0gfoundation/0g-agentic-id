//! What the routes ask about the two ways to pay for a sandbox
//! (`attestor_shared::sandbox_ways`), and how they answer when a request does
//! not fit.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::broker::{BrokerError, Placement};
use attestor_shared::sandbox::{parse_signed_object, CanonicalSignedMessage, SandboxGrant};
use attestor_shared::sandbox_ways::{Refused, SandboxWays, Way};
use attestor_shared::SandboxEnvelope;
use axum::http::StatusCode;
use base64::Engine as _;
use std::future::Future;
use std::time::Duration;

/// How long a route that somebody waits at waits for the sandbox broker.
pub(super) const BROKER_WAITS: Duration = Duration::from_secs(10);
/// A signed grant or revocation takes effect once: whoever hands one on waits
/// longer than the broker takes at most (15 seconds), to learn what came of it.
pub(super) const RELAY_WAITS: Duration = Duration::from_secs(20);

pub(super) fn refused(error: anyhow::Error) -> ApiError {
    match error.downcast::<Refused>() {
        Ok(refused) => {
            let status = match refused {
                Refused::WrongSeller | Refused::NotThePayer(_) => StatusCode::CONFLICT,
                Refused::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
                Refused::Request(_) | Refused::UsedAlready => StatusCode::BAD_REQUEST,
            };
            ApiError::with_code(status, refused.code(), refused.to_string())
        }
        Err(error) => error.into(),
    }
}

/// The broker was asked and did not answer.
pub(super) fn broker_unavailable() -> ApiError {
    unavailable("the sandbox broker is not available right now; try again")
}

pub(super) fn unavailable(why: impl Into<String>) -> ApiError {
    refused(Refused::Unavailable(why.into()).into())
}

/// `Some` when the broker takes nothing from this attestor. No payer can mend
/// that, so none is asked for a permission or for money.
pub(super) fn turned_away(error: &anyhow::Error) -> Option<ApiError> {
    error
        .downcast_ref::<BrokerError>()
        .filter(|refusal| refusal.code == "grantee_not_allowed")
        .map(|refusal| unavailable(refusal.sentence()))
}

/// The payer has not allowed this attestor to do `action` at the broker. A
/// client has the payer sign that and sends the request again.
pub(super) fn grant_missing(status: StatusCode, action: &str) -> ApiError {
    ApiError::with_code(
        status,
        "sandbox_grant_missing",
        format!(
            "the wallet that pays has not allowed AgentDNA to {action} sandboxes on its 0G account, or that permission has ended; allow it and try again"
        ),
    )
    .with_details(serde_json::json!({ "way": "account", "action": action }))
}

pub(super) fn allows(grant: Option<&SandboxGrant>, action: &str) -> bool {
    grant.is_some_and(|grant| {
        grant
            .actions
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(action))
    })
}

/// The broker starts nothing for a payer who has not allowed it. The worker
/// learns that too, but only when nobody is there to allow it. Without an
/// answer the payer's own start goes on; one under a delegation does not, as
/// on the deposit way.
pub(super) async fn check_start_allowed(
    state: &AppState,
    placement: &Placement,
    delegated: bool,
) -> ApiResult<()> {
    let account = state.ways.account_of(placement).map_err(refused)?;
    match within(account.broker.grant(placement.payer)).await {
        Ok(grant) if allows(grant.as_ref(), "start") => Ok(()),
        Ok(_) => Err(grant_missing(StatusCode::CONFLICT, "start")),
        Err(error) => {
            tracing::warn!(payer = %placement.payer, %error, "grant for a start not read");
            match turned_away(&error) {
                Some(answer) => Err(answer),
                None if delegated => Err(broker_unavailable()),
                None => Ok(()),
            }
        }
    }
}

/// Whom an envelope names, before anything about it is checked. One that
/// cannot be read is refused where every envelope is read.
pub(super) async fn way_named(state: &AppState, envelope: &SandboxEnvelope) -> ApiResult<Way> {
    let message = base64::engine::general_purpose::STANDARD
        .decode(envelope.signed_message_b64.as_bytes())
        .ok()
        .and_then(|bytes| parse_signed_object::<CanonicalSignedMessage>(&bytes).ok());
    match message {
        Some(message) => state.ways.way_of_create(&message).await.map_err(refused),
        None => Ok(Way::Deposit),
    }
}

/// `ask`, for at most [`BROKER_WAITS`].
pub(super) async fn within<T>(ask: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    tokio::time::timeout(BROKER_WAITS, ask)
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("the sandbox broker did not answer in time")))
}

/// A call about `sandbox_id` from a route somebody waits at: the deposit
/// provider gets the time it always had, the broker [`BROKER_WAITS`].
pub(super) async fn answered<T>(
    ways: &SandboxWays,
    sandbox_id: &str,
    call: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    match ways.placement(sandbox_id).await? {
        Some(_) => within(call).await,
        None => call.await,
    }
}

/// `call`, which goes on when nobody waits for it any more: a stop is not
/// taken back because its answer takes long.
pub(super) fn goes_on<T: Send + 'static>(
    call: impl Future<Output = anyhow::Result<T>> + Send + 'static,
) -> impl Future<Output = anyhow::Result<T>> {
    let call = tokio::spawn(call);
    async { call.await? }
}
