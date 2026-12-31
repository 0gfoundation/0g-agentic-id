//! Deletes the sandboxes that somebody pays for on the account way and no
//! agent uses: the answer of their create was lost, or the worker stopped
//! before it was written down.

use crate::jobs::Ctx;
use alloy::primitives::Address;
use attestor_shared::broker::AccountWay;
use attestor_shared::placements::CreateNote;
use std::collections::{BTreeSet, HashSet};
use std::ops::RangeInclusive;
use std::time::Duration;
use tokio::time::Instant;

/// By then the broker has answered a create or given it up, and whoever
/// waited for the answer has written it down.
const OLD_ENOUGH_SECS: i64 = 600;
/// When the broker can have taken a create on, counted from its note: at
/// once, or a little before by a clock that is behind, and at the latest when
/// it has tried every provider that offers the wanted image.
const ORDERED_AFTER_NOTE: RangeInclusive<i64> = -120..=300;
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
/// a day, starts a round of everybody who ever paid or owns an agent: notes
/// are not the only trace a sandbox can lose, and an older database that was
/// restored has none of it.
#[derive(Default)]
struct Passes {
    last_round: Option<Instant>,
    /// Those of that round nobody looked at yet.
    left: BTreeSet<Address>,
}

impl Passes {
    async fn pass(&mut self, ctx: &Ctx, way: &AccountWay, broker: &str) {
        if self
            .last_round
            .map_or(true, |at| at.elapsed() >= BETWEEN_ROUNDS)
        {
            match everybody(ctx, broker).await {
                Ok(everybody) => {
                    self.last_round = Some(Instant::now());
                    self.left.extend(everybody);
                }
                Err(error) => {
                    tracing::warn!(%error, "the payers of the account way could not be read; the next pass tries again")
                }
            }
        }
        let mut payers = ctx
            .notes
            .payers_with_old_notes(broker, OLD_ENOUGH_SECS)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "the notes of creates could not be read; the next pass tries again");
                Vec::new()
            });
        let noted = payers.len();
        let mut others = self.left.clone();
        others.retain(|payer| !payers.contains(payer));
        payers.extend(others);
        let started = Instant::now();
        let mut failed = Vec::new();
        for (i, payer) in payers.into_iter().enumerate() {
            // A round does not keep the next pass from whom there is a note of.
            if i >= noted && started.elapsed() >= BETWEEN_PASSES {
                break;
            }
            match look_at(ctx, way, broker, payer, self.left.contains(&payer)).await {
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

/// Whoever a sandbox of this attestor may have been ordered for.
async fn everybody(ctx: &Ctx, broker: &str) -> anyhow::Result<Vec<Address>> {
    let mut everybody = ctx.placement_queries.payers_of_broker(broker).await?;
    everybody.extend(ctx.deployments.owners().await?);
    Ok(everybody)
}

async fn notes_of(ctx: &Ctx, broker: &str, payer: Address) -> anyhow::Result<Vec<CreateNote>> {
    let mut notes = ctx.notes.notes_of(payer).await?;
    notes.retain(|note| note.broker_app_id == broker);
    Ok(notes)
}

/// Deletes what `payer` pays for and no agent uses, and forgets the notes of
/// creates that are settled by it. What cannot be read deletes nothing.
async fn look_at(
    ctx: &Ctx,
    way: &AccountWay,
    broker: &str,
    payer: Address,
    in_round: bool,
) -> anyhow::Result<()> {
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

    let mut nameless = Vec::new();
    let mut unsettled = HashSet::new();
    let mut failure = None;
    for order in &orders {
        let id = &order.sandbox_id;
        let placement = placements.get(id);
        let Some(seal) = placement.map(|p| p.seal_id).or(order.seal_id) else {
            // Its provider does not answer now; the list has its label again
            // when it does.
            nameless.push(id);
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
        let lost_answer = |note: &CreateNote| {
            let after = order.ordered_at.map(|at| at - note.sent_at);
            note.seal_id == seal && after.is_some_and(|secs| ORDERED_AFTER_NOTE.contains(&secs))
        };
        if placement.is_none() && !taken.iter().any(lost_answer) {
            tracing::error!(
                sandbox_id = %id, seal_id = %seal, %payer, ordered_at = ?order.ordered_at,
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
        .filter(|note| nameless.is_empty() && !unsettled.contains(&note.seal_id))
        .map(|note| note.id)
        .collect();
    if !settled.is_empty() {
        ctx.notes.settle(&settled).await?;
    }
    if in_round && !nameless.is_empty() {
        tracing::warn!(
            sandboxes = ?nameless, %payer,
            "nobody can say which agents these sandboxes are of: their provider does not name them, \
             and this attestor has not written them down"
        );
    }
    failure.map_or(Ok(()), Err)
}

/// What the account way of this worker does not reach, because it belongs to
/// a broker that is not configured any more.
pub struct Elsewhere {
    /// Agents whose sandbox was bought there.
    pub agents: usize,
    /// Creates that were noted there and never settled.
    pub creates: usize,
}

pub async fn elsewhere(ctx: &Ctx) -> anyhow::Result<Elsewhere> {
    let broker = ctx.cfg.sandbox_broker.as_ref().map_or("", |b| &b.app_id);
    let bought = ctx.placement_queries.at_other_brokers(broker).await?;
    let mut agents = 0;
    if !bought.is_empty() {
        let bought: HashSet<String> = bought.into_iter().collect();
        let used = ctx.deployments.list_all().await?.into_iter();
        agents = used
            .filter_map(|agent| agent.sandbox_id)
            .filter(|id| bought.contains(id))
            .count();
    }
    let creates = ctx.notes.count_at_other_brokers(broker).await?;
    Ok(Elsewhere { agents, creates })
}

#[cfg(test)]
#[path = "lost_creates_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "price_tests.rs"]
mod price_tests;
