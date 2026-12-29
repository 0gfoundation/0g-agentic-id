//! `POST /sandbox-account`: a wallet asks which 0G account pays for what it
//! orders at the sandbox broker, and how that account stands. The question is
//! signed by the wallet, for the broker; this attestor, which knows the
//! broker's certificate, hands it on and the answer back. A wallet that has no
//! 0G account gets the broker's 403 `unknown_key`.

use super::sandbox_grant::{body_hash_matches, canonical_of};
use super::ways::{broker_unavailable, within};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use attestor_shared::SandboxEnvelope;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

const QUESTION: &str = "GET:/v1/account";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountQuestion {
    pub sandbox_envelope: SandboxEnvelope,
}

pub(crate) async fn handle(
    State(state): State<AppState>,
    Json(asked): Json<AccountQuestion>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let account = state
        .ways
        .account()
        .ok_or_else(|| ApiError::bad_request("this attestor has no sandbox broker"))?;
    let envelope = asked.sandbox_envelope;
    let signed = canonical_of(&envelope)?;
    if signed.action != QUESTION {
        return Err(ApiError::bad_request(format!(
            "envelope action must be {QUESTION:?}, got {:?}",
            signed.action
        )));
    }
    body_hash_matches(&signed, "")?;
    attestor_shared::sandbox::verify_envelope(&envelope, state.crypto.as_ref())
        .map_err(|e| ApiError::unauthorized(format!("envelope: {e}")))?;
    let (status, answer) = within(account.broker.relay_account(&envelope))
        .await
        .map_err(|error| {
            tracing::warn!(wallet = %envelope.wallet_address, %error, "account at the sandbox broker not read");
            broker_unavailable()
        })?;
    match (StatusCode::from_u16(status), serde_json::from_str(&answer)) {
        (Ok(status), Ok(answer)) => Ok((status, Json(answer))),
        _ => {
            tracing::warn!(wallet = %envelope.wallet_address, status, "the sandbox broker's answer about an account cannot be read");
            Err(broker_unavailable())
        }
    }
}
