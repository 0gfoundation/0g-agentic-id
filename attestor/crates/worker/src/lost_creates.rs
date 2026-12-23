//! Deletes the sandboxes that somebody pays for on the account way and no
//! agent uses: the answer of their create was lost, or the worker stopped
//! before it was written down.

use crate::jobs::Ctx;
use alloy::primitives::Address;
use attestor_shared::broker::AccountWay;
use attestor_shared::placements::CreateNote;
use std::collections::{BTreeSet, HashSet};
use std::time::Duration;
use tokio::time::Instant;

/// By then the broker has answered a create or given it up, and whoever
/// waited for the answer has written it down.
const OLD_ENOUGH_SECS: i64 = 600;
const BETWEEN_PASSES: Duration = Duration::from_secs(60);
const BETWEEN_ROUNDS: Duration = Duration::from_secs(24 * 3600);

/// Runs for as long as the worker does.
pub async fn run(ctx: Ctx) {
    let (Some(way), Some(broker)) = (ctx.ways.account(), &ctx.cfg.sandbox_broker) else {
        return;
    };
    let mut passes = Passes::default();
    loop {
        passes.pass(&ctx, way, &broker.app_id).await;
        tokio::time::sleep(BETWEEN_PASSES).await;
    }
}

/// Every pass looks at the payers with an old note. The first one, and one
/// a day, looks at everybody who ever paid: notes are not the only trace a
/// sandbox can lose.
#[derive(Default)]
struct Passes {
    last_round: Option<Instant>,
    /// Those of that round nobody could look at yet.
    left: BTreeSet<Address>,
}

impl Passes {
    async fn pass(&mut self, ctx: &Ctx, way: &AccountWay, broker: &str) {
        if self
            .last_round
            .map_or(true, |at| at.elapsed() >= BETWEEN_ROUNDS)
        {
            match ctx.placement_queries.payers_of_broker(broker).await {
                Ok(payers) => {
                    self.last_round = Some(Instant::now());
                    self.left.extend(payers);
                }
                Err(error) => {
                    tracing::warn!(%error, "the payers of the account way could not be read; the next pass tries again")
                }
            }
        }
        let mut payers = self.left.clone();
        match ctx
            .notes
            .payers_with_old_notes(broker, OLD_ENOUGH_SECS)
            .await
        {
            Ok(noted) => payers.extend(noted),
            Err(error) => {
                tracing::warn!(%error, "the notes of creates could not be read; the next pass tries again")
            }
        }
        let mut failed = Vec::new();
        for payer in payers {
            match look_at(ctx, way, broker, payer).await {
                Ok(()) => {
                    self.left.remove(&payer);
                }
                Err(error) => failed.push((payer, error)),
            }
        }
        if let Some((payer, error)) = failed.first() {
            tracing::warn!(
                payers = failed.len(), %payer, %error,
                "lost sandboxes could not be looked for or not be deleted; the next pass tries again"
            );
        }
    }
}

async fn notes_of(ctx: &Ctx, broker: &str, payer: Address) -> anyhow::Result<Vec<CreateNote>> {
    let mut notes = ctx.notes.notes_of(payer).await?;
    notes.retain(|note| note.broker_app_id == broker);
    Ok(notes)
}

/// Deletes what `payer` pays for and no agent uses, and forgets the notes of
/// creates that are settled by it. What cannot be read deletes nothing.
async fn look_at(ctx: &Ctx, way: &AccountWay, broker: &str, payer: Address) -> anyhow::Result<()> {
    let mut taken = notes_of(ctx, broker, payer).await?;
    taken.retain(|note| note.age_secs >= OLD_ENOUGH_SECS);
    let orders = way.broker.ordered_for(payer).await?;
    let ids: Vec<String> = orders.iter().map(|o| o.sandbox_id.clone()).collect();
    let placements = ctx.placements.get_many(&ids).await?;
    // After the list: whatever stands in it was noted before it was ordered.
    let mut younger = notes_of(ctx, broker, payer).await?;
    younger.retain(|note| taken.iter().all(|old| old.id != note.id));
    // Before the deployments: a sandbox moves from these results to its agent.
    let unbound = ctx.runtime_creates.holding(&ids).await?;

    let mut unknown = false;
    let mut unsettled = HashSet::new();
    let mut failure = None;
    for order in &orders {
        let id = &order.sandbox_id;
        let placement = placements.get(id);
        let Some(seal) = placement.map(|p| p.seal_id).or(order.seal_id) else {
            // Its provider does not answer now; the list has its label again
            // when it does.
            unknown = true;
            continue;
        };
        if younger.iter().any(|note| note.seal_id == seal) {
            unsettled.insert(seal);
            continue;
        }
        if unbound.contains(id) {
            continue;
        }
        let agent = ctx.deployments.get(seal).await?;
        if agent.is_some_and(|agent| agent.sandbox_id.as_deref() == Some(id.as_str())) {
            continue;
        }
        if placement.is_none() && taken.iter().all(|note| note.seal_id != seal) {
            tracing::error!(
                sandbox_id = %id, seal_id = %seal, %payer,
                "this attestor ordered a sandbox its database has never heard of, and somebody pays for it: \
                 was an older database restored, or does another attestor run as the same app? It is left alone"
            );
            continue;
        }
        match way.broker.delete(id).await {
            Ok(()) => tracing::warn!(
                sandbox_id = %id, seal_id = %seal, %payer,
                "deleted a sandbox that somebody paid for and no agent used"
            ),
            Err(error) => {
                unsettled.insert(seal);
                failure = Some(error);
            }
        }
    }
    let settled: Vec<i64> = taken
        .iter()
        .filter(|note| !unknown && !unsettled.contains(&note.seal_id))
        .map(|note| note.id)
        .collect();
    if !settled.is_empty() {
        ctx.notes.settle(&settled).await?;
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
#[path = "lost_creates_tests.rs"]
mod tests;
