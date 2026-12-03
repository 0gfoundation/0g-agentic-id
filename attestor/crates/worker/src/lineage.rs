//! Clone lineage backfill (docs/clone-merge.md).
//!
//! Before CloneGate 1.2.0 the owner mode minted clones through
//! `registerWithSeal`, which records no source; a clone without a recorded
//! source cannot merge its upstream. At start and then every hour the worker
//! records each such clone's source through `CloneGate.recordCloneSource`.
//! Before the gate is 1.2.0 it does nothing; once every clone has its source
//! it only reads.
//!
//! Which clones: every deployment row carrying an owner-mode clone recipe
//! (`clone_params`, written since issue #147) that is minted, whose source
//! row is minted too, and that has no source on chain yet. Contract-mode
//! clones minted through the gate and already have one. Clones accepted
//! before the recipe was stored are not in the database as clones and are
//! not covered.
//!
//! What is recorded: `to` = the clone's current owner; `caller` = the signer
//! the owner-mode job recorded, or 0 for a job from before the signer was
//! recorded.

use alloy::primitives::Address;
use attestor_shared::{AgentId, ChainClient, DeploymentRepo, JobCloneAuth, SealId};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct BackfillReport {
    /// Sources recorded by this run.
    pub recorded: usize,
    /// Clones that already had a source on chain.
    pub already: usize,
    /// Rows skipped: clone or source not minted.
    pub skipped: usize,
    /// Reads or transactions that failed; the next run retries them.
    pub failed: usize,
}

/// `None` when there is no gate or it is older than 1.2.0 (no
/// `recordCloneSource`): nothing is read or sent. `known` holds the clones
/// found or made to have their source on chain: kept by the caller across
/// runs, so a later run reads the chain only for the clones still without
/// one (a recorded source is never cleared).
pub async fn backfill_clone_lineage(
    chain: &dyn ChainClient,
    deployments: &dyn DeploymentRepo,
    known: &mut HashSet<AgentId>,
) -> anyhow::Result<Option<BackfillReport>> {
    match chain.clone_gate_version().await? {
        Some(v) if attestor_shared::chain::clone_gate_has_owner_path(&v) => {}
        _ => return Ok(None),
    }
    let rows = deployments.list_all().await?;
    let agent_of: HashMap<SealId, Option<AgentId>> =
        rows.iter().map(|d| (d.seal_id, d.agent_id)).collect();

    let mut report = BackfillReport::default();
    for d in &rows {
        let Some(params) = &d.clone_params else {
            continue;
        };
        let caller = match params
            .authorization
            .clone()
            .with_owner_signer(params.owner_signer)
        {
            JobCloneAuth::Owner => Address::ZERO,
            JobCloneAuth::OwnerSigned { signer } => signer,
            JobCloneAuth::Contract { .. } => continue,
        };
        let (Some(clone_id), Some(Some(source_id))) =
            (d.agent_id, agent_of.get(&params.source_seal_id).copied())
        else {
            report.skipped += 1;
            continue;
        };
        if known.contains(&clone_id) {
            report.already += 1;
            continue;
        }
        match chain.clone_source_of(clone_id).await {
            Ok(recorded) if !recorded.is_zero() => {
                known.insert(clone_id);
                report.already += 1;
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(clone = %clone_id, error = %e, "lineage backfill: cloneSourceOf failed");
                report.failed += 1;
                continue;
            }
        }
        let to = match chain.owner_of(clone_id).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(clone = %clone_id, error = %e, "lineage backfill: ownerOf failed");
                report.failed += 1;
                continue;
            }
        };
        let outcome = match chain
            .record_clone_source(source_id, clone_id, to, caller)
            .await
        {
            Ok(tx) => chain.wait_receipt(tx).await.map(|r| r.success),
            Err(e) => Err(e),
        };
        match outcome {
            Ok(true) => {
                tracing::info!(clone = %clone_id, source = %source_id, "lineage backfill: source recorded");
                known.insert(clone_id);
                report.recorded += 1;
            }
            Ok(false) => {
                tracing::warn!(clone = %clone_id, source = %source_id, "lineage backfill: recordCloneSource reverted");
                report.failed += 1;
            }
            Err(e) => {
                tracing::warn!(clone = %clone_id, source = %source_id, error = %e, "lineage backfill: recordCloneSource failed");
                report.failed += 1;
            }
        }
    }
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{B256, U256};
    use attestor_shared::mocks::{deployment_fixture, ConfigurableChain, InMemoryDeploymentRepo};
    use attestor_shared::{CloneRetryParams, Deployment};

    fn row(seal: u8, agent: Option<u64>, clone_of: Option<(u8, JobCloneAuth)>) -> Deployment {
        let mut d = deployment_fixture(B256::repeat_byte(seal));
        d.agent_id = agent.map(U256::from);
        d.clone_params = clone_of.map(|(src, authorization)| CloneRetryParams {
            source_seal_id: B256::repeat_byte(src),
            name: "n".into(),
            description: String::new(),
            image: None,
            authorization,
            owner_signer: None,
        });
        d
    }

    fn signer() -> Address {
        Address::from([0x5a; 20])
    }

    #[tokio::test]
    async fn records_owner_mode_clones_once() {
        let chain = ConfigurableChain::new();
        *chain.clone_gate.version.lock().unwrap() = Some("1.2.0".into());
        let repo = InMemoryDeploymentRepo::new();
        repo.seed(row(1, Some(10), None)); // source
        repo.seed(row(2, Some(11), Some((1, JobCloneAuth::Owner)))); // legacy owner clone
        repo.seed(row(
            3,
            Some(12),
            Some((1, JobCloneAuth::OwnerSigned { signer: signer() })),
        ));
        repo.seed(row(
            4,
            Some(13),
            Some((
                1,
                JobCloneAuth::Contract {
                    authorizer: Address::ZERO,
                    auth_data: Default::default(),
                    caller: Address::ZERO,
                },
            )),
        ));
        repo.seed(row(5, None, Some((1, JobCloneAuth::Owner)))); // clone not minted
        chain
            .clone_gate
            .sources
            .lock()
            .unwrap()
            .insert(U256::from(12u64), U256::from(10u64)); // already has lineage

        let mut known = HashSet::new();
        let report = backfill_clone_lineage(&chain, &repo, &mut known)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            report,
            BackfillReport {
                recorded: 1,
                already: 1,
                skipped: 1,
                failed: 0
            }
        );
        let recorded = chain.clone_gate.recorded.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        let (source, clone, _to, caller) = recorded[0];
        assert_eq!((source, clone), (U256::from(10u64), U256::from(11u64)));
        assert_eq!(caller, Address::ZERO, "legacy job: signer not recorded");

        // A second run finds nothing left to record.
        let again = backfill_clone_lineage(&chain, &repo, &mut HashSet::new())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.recorded, 0);
        assert_eq!(again.already, 2);

        // With the clones known from the first run, the chain is not read
        // for them again (were it read, the cleared map would be noticed).
        chain.clone_gate.sources.lock().unwrap().clear();
        let cached = backfill_clone_lineage(&chain, &repo, &mut known)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((cached.recorded, cached.already), (0, 2));
    }

    #[tokio::test]
    async fn does_nothing_before_a_1_2_gate() {
        let chain = ConfigurableChain::new();
        let repo = InMemoryDeploymentRepo::new();
        repo.seed(row(1, Some(10), None));
        repo.seed(row(2, Some(11), Some((1, JobCloneAuth::Owner))));
        for version in [Some("1.1.0"), None] {
            *chain.clone_gate.version.lock().unwrap() = version.map(str::to_string);
            assert_eq!(
                backfill_clone_lineage(&chain, &repo, &mut HashSet::new())
                    .await
                    .unwrap(),
                None
            );
        }
        assert!(chain.clone_gate.recorded.lock().unwrap().is_empty());
    }
}
