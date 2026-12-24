//! Deploy-edge preflight: the two owner prerequisites (trust-roots ack +
//! prepaid sandbox balance) checked SYNCHRONOUSLY at request accept.
//!
//! Without this, a request that will inevitably fail is accepted, burns a
//! worker slot, and the real error (a sandbox 402) surfaces minutes later
//! with no request context — the owner sees an agent stuck in a phase and
//! has to go digging. Checking here turns both into an immediate,
//! actionable 402 with a stable error code the console/SDK can route to
//! the matching fix-up flow (ack modal / top-up modal).
//!
//! Each check self-disables when its chain surface isn't configured
//! (zero/absent addresses or app ids) so dev/mock environments keep
//! working unchanged. Chain read errors fail OPEN with a warn log: the
//! gate exists to improve errors, not to add an availability dependency —
//! the worker-side failure still backstops whatever slips through.

use super::ways::{allows, grant_missing, turned_away, unavailable, within};
use crate::error::ApiError;
use crate::state::AppState;
use alloy::primitives::{Address, U256};
use attestor_shared::broker::{AccountWay, BrokerError};
use attestor_shared::sandbox_ways::Way;
use attestor_shared::traits::ChainClient;
use axum::http::StatusCode;

/// 0.1 OG — the same floor the console's top-up gate uses.
const MIN_SANDBOX_BALANCE_WEI: U256 = U256::from_limbs([100_000_000_000_000_000u64, 0, 0, 0]);

/// What `payer` needs before a sandbox is created on `way`.
pub async fn check_payer_ready(
    state: &AppState,
    payer: Address,
    way: Way,
) -> Result<(), ApiError> {
    match (way, state.ways.account()) {
        (Way::Account, Some(account)) => check_account_ready(state, payer, account).await,
        _ => check_owner_ready(state, payer).await,
    }
}

/// The apps whose code an owner acknowledges. With `sandbox` it is the deposit
/// provider's too; what the broker chooses from, the broker checks.
fn trust_roots(state: &AppState, sandbox: bool) -> Vec<(&'static str, Option<&str>)> {
    let mut roots = vec![
        ("attestor", state.cfg.app_id.as_deref()),
        ("kms", state.cfg.kms_app_id.as_deref()),
    ];
    if sandbox {
        roots.push(("sandbox", state.cfg.sandbox_app_id.as_deref()));
    }
    roots
}

/// A 0G account pays when its wallet has allowed this attestor to order and
/// the account serves. An answer that cannot be had lets the request through.
async fn check_account_ready(
    state: &AppState,
    payer: Address,
    account: &AccountWay,
) -> Result<(), ApiError> {
    check_inner(
        state.chain.as_ref(),
        payer,
        state.cfg.tapp_registry_addr,
        &trust_roots(state, false),
        None,
        None,
    )
    .await?;

    let not_allowed = || grant_missing(StatusCode::PAYMENT_REQUIRED, "create");
    let (grant, account) = tokio::join!(
        within(account.broker.grant(payer)),
        within(account.broker.payer_account(payer)),
    );
    let allowed = match grant {
        Ok(grant) if !allows(grant.as_ref(), "create") => return Err(not_allowed()),
        Ok(_) => true,
        Err(error) => {
            if let Some(answer) = turned_away(&error) {
                return Err(answer);
            }
            tracing::warn!(%payer, %error, "preflight grant read failed (failing open)");
            false
        }
    };
    let (reason, refusal) = match account {
        Ok(account) if account.serve => return Ok(()),
        Ok(account) => (
            account.reason.clone(),
            BrokerError {
                excluded_max_hourly: 0,
                op: "account",
                status: 403,
                code: "verdict".into(),
                detail: account.reason,
            },
        ),
        Err(error) => match error.downcast_ref::<BrokerError>() {
            Some(refusal) if refusal.code == "grantee_not_allowed" => {
                return Err(unavailable(refusal.sentence()))
            }
            // The broker has just shown the payer's permission: asking for it
            // again would never end.
            Some(refusal) if refusal.code == "no_grant" && allowed => {
                tracing::warn!(%payer, "the sandbox broker shows a grant and does not take it");
                return Err(unavailable(
                    "the sandbox broker takes no requests from AgentDNA for this wallet at the moment; try again later",
                ));
            }
            Some(refusal) if refusal.code == "no_grant" => return Err(not_allowed()),
            Some(refusal)
                if matches!(
                    refusal.code.as_str(),
                    "unknown_key" | "key_not_usable" | "key_unusable"
                ) =>
            {
                (refusal.code.clone(), refusal.clone())
            }
            _ => {
                tracing::warn!(%payer, %error, "preflight account read failed (failing open)");
                return Ok(());
            }
        },
    };
    Err(
        ApiError::precondition("account_refused", refusal.sentence())
            .with_details(serde_json::json!({ "reason": reason })),
    )
}

/// Check trust-roots ack + sandbox balance for `owner`. `Ok(())` when both
/// pass or are unconfigured; `Err(402 …)` with code `trust_roots_not_acked`
/// or `insufficient_sandbox_balance` otherwise.
pub async fn check_owner_ready(state: &AppState, owner: Address) -> Result<(), ApiError> {
    let provider = state
        .sandbox
        .service_identity()
        .await
        .map_err(|_| ApiError::internal("sandbox identity lookup unavailable"))?
        .map(|(provider, _)| provider)
        .or(state.cfg.sandbox_provider_addr);
    check_inner(
        state.chain.as_ref(),
        owner,
        state.cfg.tapp_registry_addr,
        &trust_roots(state, true),
        state.cfg.sandbox_serving_addr,
        provider,
    )
    .await
}

/// A clone creates no sandbox: with two ways to pay for one, whoever brings it
/// online later is asked then.
pub async fn check_cloner_ready(state: &AppState, cloner: Address) -> Result<(), ApiError> {
    if state.ways.account().is_some() {
        check_owner_trust_ready(state, cloner).await
    } else {
        check_owner_ready(state, cloner).await
    }
}

/// Minting an agent does not allocate compute. The NFT owner still
/// acknowledges the configured trust roots, but need not fund a sandbox
/// balance when a delegated operator will provision and pay for it later. The
/// deposit provider is a trust root only while nobody else runs sandboxes.
pub async fn check_owner_trust_ready(state: &AppState, owner: Address) -> Result<(), ApiError> {
    check_inner(
        state.chain.as_ref(),
        owner,
        state.cfg.tapp_registry_addr,
        &trust_roots(state, state.ways.account().is_none()),
        None,
        None,
    )
    .await
}

async fn check_inner(
    chain: &dyn ChainClient,
    owner: Address,
    registry: Address,
    slots: &[(&str, Option<&str>)],
    serving: Option<Address>,
    provider: Option<Address>,
) -> Result<(), ApiError> {
    // ── Trust roots ─────────────────────────────────────────────────
    if registry != Address::ZERO {
        let mut missing: Vec<String> = Vec::new();
        for (label, id) in slots {
            let Some(app_id) = id.filter(|s| !s.is_empty()) else {
                continue; // slot unconfigured — dev setups leave these blank
            };
            match chain.is_acknowledged(registry, owner, app_id).await {
                Ok(true) => {}
                Ok(false) => missing.push(format!("{app_id} ({label})")),
                Err(e) => {
                    tracing::warn!(%owner, app_id, "preflight ack read failed (failing open): {e:#}");
                }
            }
        }
        if !missing.is_empty() {
            return Err(ApiError::precondition(
                "trust_roots_not_acked",
                format!(
                    "trust roots not acknowledged for this wallet: {} — call TappRegistry.acknowledgeApps (console: the ack dialog; SDK: ack()) and retry",
                    missing.join(", ")
                ),
            ));
        }
    }

    // ── Prepaid sandbox balance ─────────────────────────────────────
    if let (Some(serving), Some(provider)) = (
        serving.filter(|a| *a != Address::ZERO),
        provider.filter(|a| *a != Address::ZERO),
    ) {
        match chain.sandbox_balance(serving, owner, provider).await {
            Ok(bal) if bal < MIN_SANDBOX_BALANCE_WEI => {
                return Err(ApiError::precondition(
                    "insufficient_sandbox_balance",
                    format!(
                        "prepaid sandbox balance is {bal} wei, below the 0.1 OG minimum — deposit via SandboxServing (console: top-up dialog; SDK: deposit()) and retry"
                    ),
                ));
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(%owner, "preflight balance read failed (failing open): {e:#}");
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use attestor_shared::mocks::ConfigurableChain;

    fn addr(n: u8) -> Address {
        Address::repeat_byte(n)
    }
    const SLOTS: &[(&str, Option<&str>)] = &[
        ("attestor", Some("0g-attestor-dev")),
        ("kms", Some("0g-kms-dev")),
        ("sandbox", Some("0g-sandbox-provider-dev")),
    ];

    #[tokio::test]
    async fn passes_when_acked_and_funded() {
        let chain = ConfigurableChain::new(); // permissive defaults
        let r = check_inner(
            &chain,
            addr(9),
            addr(1),
            SLOTS,
            Some(addr(2)),
            Some(addr(3)),
        )
        .await;
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn rejects_unacked_with_stable_code() {
        let chain = ConfigurableChain::new();
        chain.set_acked(false);
        let e = check_inner(
            &chain,
            addr(9),
            addr(1),
            SLOTS,
            Some(addr(2)),
            Some(addr(3)),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, "trust_roots_not_acked");
        assert!(
            e.message.contains("0g-kms-dev"),
            "names every missing slot: {}",
            e.message
        );
    }

    #[tokio::test]
    async fn rejects_low_balance_with_stable_code() {
        let chain = ConfigurableChain::new();
        chain.set_sandbox_balance(U256::from(1u64)); // 1 wei < 0.1 OG
        let e = check_inner(
            &chain,
            addr(9),
            addr(1),
            SLOTS,
            Some(addr(2)),
            Some(addr(3)),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, "insufficient_sandbox_balance");
    }

    #[tokio::test]
    async fn boundary_exactly_min_balance_passes() {
        let chain = ConfigurableChain::new();
        chain.set_sandbox_balance(MIN_SANDBOX_BALANCE_WEI);
        let r = check_inner(
            &chain,
            addr(9),
            addr(1),
            SLOTS,
            Some(addr(2)),
            Some(addr(3)),
        )
        .await;
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn unconfigured_surfaces_self_disable() {
        // Hostile knobs but nothing configured: zero registry disables the
        // ack check, absent serving/provider disables the balance check.
        let chain = ConfigurableChain::new();
        chain.set_acked(false);
        chain.set_sandbox_balance(U256::ZERO);
        let r = check_inner(&chain, addr(9), Address::ZERO, SLOTS, None, None).await;
        assert!(r.is_ok());
    }
}
