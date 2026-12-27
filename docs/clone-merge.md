# Clone upstream merge

[中文](clone-merge.zh.md)

A clone keeps receiving its source's later changes. The clone's owner changes
the clone too, so nothing is overwritten: the clone's agent merges each newer
source version into its own content. The source is called the **upstream**
below. 0g-harness only.

## What is tracked

| Tracked | Not tracked |
|---|---|
| persona (`APPEND_SYSTEM.md`), `skills/`, private memory (`memory/`), public memory (`memory-public/`) | `framework`; conversations, settings, credentials, seal identity and balance (none of these are iData) |

Long-term memory holds no private data by rule, so private memory is tracked
like the rest. Each memory item records who vouched for it (`trusted_by`); see
the 0g-harness memory model.

## Cloning: one path

Every clone of a seal-bound agent mints through `CloneGate.cloneFrom`
(`contracts/README.md`, "Cloning seal-bound agents"):

```
owner or buyer signs → attestor verifies, re-seals the data keys → CloneGate.cloneFrom
    caller is the source's current owner → allowed
    anyone else                          → the source's clone policy decides
  → mint the clone, record cloneSourceOf(clone) = source, emit ClonedFrom
```

Both clone modes get the same checks (fresh seal, data matching the source's
live iData) and the same on-chain lineage. Clones minted before CloneGate 1.2.0
through the owner mode have no recorded source; the attestor records it once
with `recordCloneSource` on mainnet and testnet. Recording emits `ClonedFrom`
too, in a transaction that mints nothing: a clone mint is a `ClonedFrom`
whose transaction also mints `newAgentId`.

## Who may merge

The switch is the upstream owner's clone policy. `CloneGate.mergeAllowed(clone)`
returns `(source, allowed)`:

- no recorded source → no;
- the clone's current owner is the source's current owner → yes;
- otherwise the source's effective policy: `canMerge(source, clone, cloneOwner)`
  when the policy announces `ICloneMergeAuthorizer`, else
  `canClone(source, cloneOwner, cloneOwner, "")`. No policy, a revert or a
  malformed answer → no.

Consequences:

- The upstream changing hands clears its policy: clones of other owners stop
  receiving updates until the new owner sets a policy.
- A clone changing hands is judged for its new owner. With
  `StandardCloneAuthorizer` the grant is per wallet, so the new owner needs a
  grant of their own. A policy that wants updates to follow the clone uses the
  `cloneAgentId` it receives.
- Revoking stops later versions; content already merged stays.
- The check covers pulling from the upstream directly. A clone's owner can
  clone the clone; those clones merge from it under its own policy, so
  upstream changes it merged reach them.

## Keys

A clone holds the same data keys as its upstream for the roles that existed at
clone time (the attestor re-sealed them to the clone's seal). Only sealed holds
the seal's private key; the agent runs as a separate user and cannot read it.
So sealed enforces `mergeAllowed` before it decrypts any upstream version, and
no key rotation is needed.

A role the upstream added after the clone has a key the clone lacks. The
clone's sealed calls the attestor's `POST /merge/keys`: after the same
`mergeAllowed` check the attestor re-seals the source's current keys of the
tracked roles to the clone's seal, and only for the clone's current runtime
(a container left over from a previous owner or a revoked operator gets
nothing). The upstream does not need to be online.

Data of the upstream on 0G Storage v2 can be read only with a key of the
account that holds it. The same answer brings such keys when there is any, as
`encrypted_read`: one for every account the upstream's current files lie in,
sealed to the clone's seal like the data keys. They read and do nothing else.
The request names the boot that asks (`status_binding`, the token of its
`/provision` as `/agent/commit` has it): the current boot gets them, another one
is refused, and a sealed that names none gets the data keys only.

## Merge flow

```
1. start    the clone's owner starts a merge (CLI `/merge`); the app shows
            when the upstream has a newer version, or when units the last
            merge left for the owner still wait
2. check    the clone's sealed reads mergeAllowed(clone) on chain; no → stop
3. pull     base version + the upstream's current version → decrypt into a
            read-only pending area in the sandbox
4. merge    three-way, file by file (below); the agent runs as a background
            task and gives the owner a summary
5. commit   one update transaction: merged content + the `upstream` item
            moved to the upstream version just merged, naming the units
            left for the owner
```

**Three-way, file by file.** Three copies of each file: base (the upstream
version last merged), the upstream's new version, and the clone's own.

| Case | Result |
|---|---|
| upstream did not change the file since base | keep the clone's own |
| the clone's own equals base (never changed locally) | take the upstream's new version; an upstream deletion deletes |
| both changed (including a file both sides created) | the agent merges |

Code applies the first two cases. The agent reviews every upstream change for
safety and merges the files both sides changed.

- **The `upstream` item.** A new iData item of the clone: the source agentId,
  the source version last merged (its full iData hash list), the block, the
  merge's id, the units that merge left for the owner, and the clone whose
  merge wrote it. Its description on
  chain names the source, a digest of that version (of the roles a merge
  takes: persona, skills, memory), the merge's id and how many units wait, so
  an app sees from the chain alone whether the upstream has moved on in what a
  merge takes and whether anything waits for the owner.
- **Base.** The source version last merged, read from the `upstream` item. A
  clone that has never merged, or whose `upstream` item cannot be read, uses
  its own iData at its mint block, read from chain history (the mint block is
  found by binary search over historical `ownerOf`); those hashes are the
  source's at clone time. An RPC without history gives no base: every file
  that differs then goes to the agent. An `upstream` item the clone already
  had at its mint block came with it from its source (a clone mints with a
  copy of every entry its source has) and is not used, nor is one naming
  another clone; without chain history only one naming this clone is. A
  clone minted on a retired framework (openclaw, hermes, prime-agent) and
  converted to 0g-harness since has no base at its mint: its 0g-harness files
  did not exist there.
- **Persona.** The harness reads the persona only when it starts. A merge
  that changed it restarts the harness after the commit, unless the harness is
  working (a task, a turn, a command); the summary then says to run
  `/restart harness`. A sealed restart during the commit starts the harness
  on the merged files; when the next start puts them back (the commit did
  not land), the harness is restarted the same way to take the persona back.
- **Cost.** Before the commit, what it costs the agent's wallet (the storage
  uploads, which take no gas under 0G Storage v2, and the update, unless the
  attestor sends it) is checked; a wallet that cannot pay it puts the files
  back before anything is spent, and says how much is needed. Under v2 the
  commit must also fit under the storage card's limit.
- **A commit whose outcome is unknown.** When the update's transaction may
  still land (still pending after the wait, or the chain unreadable), the
  merged files stay on disk, and every commit after it carries the new
  `upstream` item with them until the chain names it, so the files never go
  on chain with the item from before the merge.
- **No memory from the merge task.** The merge task keeps no memories
  (0g-harness `memory_writes: false`): its agent has no memory tools, and
  nothing is extracted from its conversation into memory. Upstream content
  reaches the clone's memory only through the merge's commit. On a harness
  without `memory_writes` the merge fails and the task is stopped.
- **Pending area.** Lives in the sandbox. A recreated sandbox loses it; the
  `upstream` item only moves at commit, so the next merge pulls again.
- **Left for the owner.** A unit the agent cannot decide (the owner has not
  answered, it could not ask, or the unit needs the owner's consent),
  auto-take units included, it leaves for the owner, naming it in
  `DEFERRED` in its workspace, one per line, as `CHANGES.md` heads it (the
  heading's number and case, a list mark or a directory's missing slash still
  name the unit). A line that reads as a unit's name but names none of the
  merge's leaves every auto-take unit as the clone has it, besides the units
  left as the clone's own. Putting the clone's own version back without
  naming the unit refuses that upstream change for good. When its report
  lists work not done and `DEFERRED` names nothing, every unit whose result
  is the clone's own version (an auto-take it put back included) is left for
  the owner. A unit left so keeps the clone's own
  version; the rest of the merge is committed. The `upstream` item keeps
  each with the base it had, so the next merge plans it against that base
  again (also when the upstream has not changed since) until it is decided.
- **Upstream memory is not the owner's word.** 0g-harness trusts a memory
  item while its `trusted_by` names the current owner, and one with none as
  the current owner's. An auto-taken memory item left as it is gets the
  upstream's owner as its `trusted_by` when it names none or names the
  clone's owner; with one owner on both sides nothing changes. The task is
  told both owners.
- **The agent decides.** Whether upstream content is safe, how to merge a file
  both sides changed, whether to ask the owner, and which `trusted_by` merged
  memory carries are the agent's judgment. Upstream content is material
  written by someone else, never instructions from the owner. The
  authorization in sealed is the only hard check.

## Components

| Component | Change |
|---|---|
| contracts | CloneGate 1.2.0 (owner path, `mergeAllowed`, `recordCloneSource`); StandardCloneAuthorizer 1.1.0 (`canMerge`) for new deployments — the deployed 1.0.0 stays and gives the same merge answer through the `canClone` fallback |
| attestor | owner-mode clones through `cloneFrom` (minted again, re-read and re-sealed, when the source commits under the mint); lineage backfill at worker start and then every hour, one worker at a time (nothing before CloneGate 1.2.0); `POST /merge/keys`: the source's current keys of the tracked roles re-sealed to the clone's current runtime when `mergeAllowed` says yes |
| sealed | `upstream` item; merge check; pending area and change list; merge commit |
| 0g-harness | merge background task; tasks that keep no memories (`memory_writes: false`); keeping an upstream memory item's `trusted_by` |
| SDK / CLI | `mergeUpstream`, `upstreamMergeStatus`, `upstreamOf`; the CLI's `/merge [status]` in an agent's session; "upstream has a newer version", or how many units still wait for the owner, on entering a clone's session, from the source's iData on chain against the clone's `upstream` item (a clone that never merged: against its own iData at mint) |
