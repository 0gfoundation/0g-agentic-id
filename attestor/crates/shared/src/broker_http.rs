//! [`crate::broker::BrokerApi`] and [`crate::broker::ProviderDirectory`] over
//! HTTPS, each peer pinned to the TLS key its tapp node attests.

mod broker;
mod providers;
#[cfg(test)]
pub(crate) mod standin;

pub use providers::{
    AppInfoFn, OwnTlsSpki, Providers, ProvidersHooks, ProvidersSettings, ResolveAppFn, ResolvedApp,
};

#[cfg(test)]
pub(crate) use providers::{HookLog, ListBroker};

pub use broker::{BrokerLimits, HttpBroker};

use crate::broker::AccountWay;
use crate::identity::AttestorDiscovery;
use crate::Config;
use std::sync::Arc;

/// The broker of `cfg.sandbox_broker` and the providers it places orders with.
/// Asks nobody yet: a broker that is down keeps neither api nor worker from
/// starting. Without `attestor` (MOCK_TEE) peers are taken at their word over
/// their plain URLs.
pub fn connect(
    cfg: &Config,
    _app_private_key: [u8; 32],
    _attestor: Option<Arc<AttestorDiscovery>>,
) -> anyhow::Result<Option<AccountWay>> {
    anyhow::ensure!(
        cfg.sandbox_broker.is_none(),
        "this build has no sandbox broker client"
    );
    Ok(None)
}
