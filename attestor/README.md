# AgenticID Attestor

> The off-chain backend for the AgenticID protocol. It coordinates
> three distinct trust domains: owner, TEE, and on-chain contracts.

Attestor sends mint txs on behalf of owners, provisions
`agent_seal_priv` to RA'd Agent TEEs, encrypts and uploads each
agent's iData to 0G Storage, and streams the on-chain index to the
frontend in real time. It sits **at the bridge between chain and
TEE** in the trust chain, and is itself registered as a Tapp app in
TappRegistry. How each `agent_seal_priv` is derived per seal by KMS
(no resident master) is covered in
[`../sealed/TRUST_MODEL.md`](../sealed/TRUST_MODEL.md).

Three binaries share a single Postgres and expose HTTP + WebSocket:

- **api**: owner entrypoints (deploy / lifecycle), container
  `/provision` + `/status` receivers, the synchronous `/probe`
  liveness check, and the WebSocket real-time event stream.
- **worker**: async job consumer. Runs mint txs and sandbox lifecycle
  calls, and brings the first data of new agents to the storage
  (`docs/sandbox-lifecycle.md`, "First data"). Carries a 60s sweep loop
  covering job retention, the job reaper, provision deadlines, and
  heartbeat staleness; a second loop that asks the chain about open
  mints; a third that sends the commits of agents (below); and one check
  after each start for sandboxes that no sweep looks at
  (`docs/sandbox-lifecycle.md`).
- **indexer**: on-chain event listener and AgentCard rebuilder.
  After persisting to Postgres, it pushes updates to the frontend
  over WS via the EventBus.

Today one node runs all three, but the design is not single-machine
bound. The queue claims jobs with `FOR UPDATE SKIP LOCKED`
(`shared/src/jobs.rs`), so any number of workers can share it; and each
agentSeal is derived per seal by KMS on demand, so any node can provision
any agent with no node-local key state. Multi-node has **not** been run
yet — production uses one KMS stable app signer with instance-bound
AgenticID authorization (plus gas), a shared Postgres outside the
per-host compose, and the **indexer kept to a single instance** (its
chain checkpoint is single-writer; two indexers would double-process
events). Tracked as the node-federation workstream.

Job payloads (owner-signed iData plaintexts, sandbox envelopes with their
env) are stored as plain JSON. A row holds its payload only while the job
is pending: the claim clears it, and so does every path that fails a job
before it runs (an undecodable payload, an expired owner envelope). At-rest
protection comes from the tapp FDE volume: `docker-compose.yml` declares
`x-tapp: data: encrypted`, which puts the Postgres named volume on the app's
KMS-keyed encrypted volume. A Postgres outside that volume (such as a shared
one for multi-node) would hold pending payloads unencrypted.

The worker runs up to 16 jobs at a time and eight stops beside them, one
agent's in order. Told to stop (SIGTERM), it takes no new job, finishes those
it has and ends; `stop_grace_period` in `docker-compose.yml` gives it a minute.
`job done` and `job failed` in its log say how long the job took (`took_ms`).

The worker never requeues a job. While one runs it refreshes the row's
heartbeat every 30 s; the sweep's reaper marks failed a running job whose
heartbeat is more than 5 min old (its worker is gone) and a pending
`/start`, `/stop` or `/reset` job whose owner envelope expires within 30 s
(the claim skips those too). For an abandoned deploy, clone, retry or reset
it fails the storage stage and an unsent mint if they are still open, so the
next create can complete them; a failed identity gives up its sandbox
(`docs/sandbox-lifecycle.md`, "The identity"). It gives a `Submitted`
container without a provision deadline the standard 5 min one, and never
touches a `Submitted` mint: the chain decides that one. A reaped job records
its cause until that follow-up has run, so a follow-up that errors, or a
sweeping worker that exits first, is retried on the next sweep, and the
retention sweep keeps the row meanwhile. A worker that was only stalled
learns from its next heartbeat that its job was reaped and drops the job;
`done`/`failed` only ever replace `running`, so its late result never
overwrites the reaped row.

The sweep also reconciles each running deployment whose container has sent
no `/status` for 15 min against its sandbox. The provider's answer decides
when it gives one: a deleted sandbox marks the agent failed, and any other
state that is not running, `error` included, marks it stopped, so the owner
can resume it. An `error` sandbox is never deleted for that: its disk is the
only copy of what the agent has not saved. A started sandbox,
or one the provider cannot report, is decided by the agent's `/healthz`:
when it does not answer, the sweep stops the sandbox and marks the agent
stopped. The sandbox is not deleted, so its billing ends while its disk is
kept. A sandbox the provider
keeps in a start state with no desired state is stopped the same way after
half an hour of stale heartbeat, its row Stopped. That verdict
rests on the stale heartbeat, so it applies only to a container that could
have reported. A container whose first provision did not run under 0.4
cannot: the attestor refuses its reports. For such a container only the
provider's answers count; it is never probed, and never deleted for being
unreachable. A 0.4 container can report only while the provider serves a
valid attestor TLS statement, which sealed pins this attestor with. So the
worker asks the provider for that statement on every sweep and acts on a
stale heartbeat only once the provider has served it at every check for the
last 15 min; that wait also follows every worker start. A provider outage
therefore leaves running agents running rather than marking them offline.
The provider's own answers do not wait.

**Commits of agents.** On AgenticID 1.5.0 and later the attestor sends the
`update` that puts an agent's changes on chain, and its wallet pays the gas.
sealed asks at `POST /agent/commit` whether a commit would be taken, and then
hands it in there. The table `agent_commits` takes one at a time for each agent,
and a pace of ten at once, then one more every seven minutes; a commit that was
mined counts once for every 750,000 gas it takes, and takes 12M at most; one that
cost no transaction counts for 30 s. All agents together make `ATTESTOR_SAVES_A_DAY`
of them in 24 hours (2,000, counted the same way, open ones included), one agent a
fifth of that, 20 at least; above the total only a container that is told to stop may
commit. The container of a boot that a stop, a reset or a change of the operator has
just ended may hand in one last commit for 60 s, or until the next boot has begun.
A last commit may run ten ahead of the pace and ten above the agent's share. It does
not wait for an open one of the same container: it takes its place while nothing was
sent for it, and goes behind it otherwise. Handed in again, it is told what became of
the first time; so is any other that is done and would have to wait for its turn. A
container that starts again with the same disk takes the place of an open one that was
not sent, too.

The worker (`crates/worker/src/commits.rs`) carries out eight at a time, those of one
agent one after the other. It reads the agent's entries, from a chain node that has
seen the agent's last commit and the block the container has read, and sends when
they are the version the commit was made from, or that of a commit before it; it
looks at them and at the owner once more when it holds the wallet. A commit that was
taken is carried out whatever becomes of its container. When the chain, the database
or the wallet cannot serve it, or AgenticID is paused or takes nothing from this
attestor, it is put back and tried again after 5 s to 2 min, and its place goes to
another one. It ends without being carried out only when

- the chain has moved on or the agent has another owner, three looks in a row;
- the contract refuses it three times in a row, its transaction reverts or gets lost
  for the third time (each is counted), or it would take more than 12M gas;
- it has been tried for 30 minutes without a transaction and its container still
  runs, or has started again: that one makes it anew (it only waits while the wallet
  has too many calls open);
- it has been tried for 30 minutes and costs more than the wallet holds, while the
  wallet could pay others;
- it was taken 6 hours ago, has been tried for 30 minutes, and its container is gone.
  The agent's row then says that what it saved last was lost, or that its stopped
  sandbox still has it;
- a later commit of the same container has taken its place.

It is not given up while it may still land. Before each try the worker looks into
`wallet_transactions` for a call of it that is under way and was never noted, because a
worker was killed or a node gave no answer: that one is followed. While the agent's
entries cannot be read, it waits, however long.

**The wallet** (`crates/shared/src/wallet.rs`). `wallet_transactions` holds every call
the attestor sends itself (mints, clones, agent URIs, commits), from before it goes
out until 7 days after it was mined. The next nonce comes from there, and a call that
is open is not sent a second time. Every 30 s the worker hands the open ones to the
chain's nodes again, so a node that forgot them or has no peers loses none. When the
first open one has not moved for 3 minutes and 60 blocks, all open ones are signed
anew with the same nonces: a quarter dearer than the dearest of them, the tip at least
what the node recommends and at most three times that, and never more than three times
`ATTESTOR_MAX_FEE_GWEI`. The fee cap goes up with it, by a tenth at least each time, since
a node replaces a transaction only when both rise; what is paid is the tip and the base
fee. From the first one on as many are raised as the wallet can pay. New calls
go out at that price, too, until an hour after the last raised one was mined. Who asks
for the hash that was sent first gets the receipt of the one that was mined.

At most 12 commits and 16 calls of all kinds are open at once, since nodes take no more
of one sender from each other. Commits beyond that wait and lose nothing; any other call
waits up to 5 minutes and then fails like one that could not be sent.

The first open one, once the nodes have refused it for 15 minutes and take an empty
transaction in its place, gives its nonce to that one. Of the time between two refusals
two minutes count at most, and the count begins anew when a node takes it or only lacks
the money for it. A call that the table does not know (an earlier image or a database restored to an
earlier moment) gives way like that, too: the empty one gets a quarter dearer until it is
taken, seven times at most. The log names it
and its agent (`concerns`): a commit is tried again (three times at most), a mint fails
and can be retried, the address of an agent has to be asked for again by emptying
`agent_uri` on its row. When the chain has gone back by N blocks, the calls it no longer
has are sent again N + 100 blocks later.

When the price that the chain wants is above the limit, nothing goes out, and the log
says so every few minutes: raise `ATTESTOR_MAX_FEE_GWEI` and start the worker anew.
Should the first call hang for another reason (the nodes keep it and never mine it),
`SELECT nonce, what, void, tip, priced_at FROM wallet_transactions WHERE settled_at IS
NULL ORDER BY nonce` shows what is open, and `UPDATE wallet_transactions SET void = TRUE
WHERE settled_at IS NULL AND nonce = <the first>` gives it up: within a minute an empty
transaction, a quarter dearer, takes its nonce. Do not delete the row: its price is
needed for that. After the database was restored to an earlier moment the nodes may hold a
call at a higher price than its row says and refuse every replacement: write that price
into `tip` and `most` of the row first.

`/provision` answers a new boot of the agent only when no commit from another disk is
open, and after a reset it waits for the old container's last one, until that
container has said that it saves nothing more, or 20 s after its end. A container
that starts again does not wait for what is on its own disk. The replaced sandbox is
deleted once it has stopped, 20 s after it was told to at the latest.

When the last container whose agent ran, on another disk and for the same owner, may not
have got everything on chain, `/provision` says why in `lost`, until the new agent runs:
sealed shows it to the owner for 30 minutes. With its last word (`over`) a container names,
for each role, the hashes under which what is on its disk is stored. The attestor keeps
that and passes it on as `last_word`; the new container compares it with the entries it
starts from, and shows `lost` only when a role is not among them. So it does not matter
which commits were open at the end, nor what the old container knew of them. The reason in
`lost` is the one for which the newest commit was given up, or what the container said
about why it could not hand one in (`left`). A container that was killed before it said a
word is judged by its last commit; without one the owner reads that something may be
missing. A container is the one that ran once the attestor has heard so (`/status`), taken
a commit of it or heard its last word. A container whose sealed commits by itself (before
0.7.0) is not asked for anything.

Each commit also says which files on 0G Storage v2 the version consists of, and
which others the container has uploaded that no version names (`loose`). The table
`agent_files` keeps from which commit to which each was named, so the files of any
past version can be told, and how much an account holds, what was uploaded for
commits that came to nothing included. These lists are nowhere else: when the
database is restored to an earlier moment, an agent that has committed since then has
no list for its version on chain. Restore to the last moment, not to the last nightly
copy. A clone made since then comes back without its source: it cannot start before you
write that into its row, `UPDATE deployments SET clone_params =
'{"source_seal_id":"0x<source>","name":"","description":""}' WHERE seal_id = '\x<clone>'`
(all three fields, or no list of agents can be read), and for a clone of such a clone into
both rows. The clean-up below keeps what it came with all the same: the indexer notes that
version (`source_versions`) when it sees the mint.

Watch the attestor's wallet. It registers the first data of new agents on storage v1, too:
one transaction for each file, at most eight open at a time, 0.59 0G on the testnet at
1,000 gwei. The worker logs an error every minute
while the oldest open commit is more than 5 minutes old and while agents have made
half of the day's commits, every ten minutes while the wallet cannot pay 100 more (or a
day's worth, if that is less) at the price it offers now, and every few minutes while
transactions hang at the highest price it offers. The api logs a warning when nothing has become of a commit in
20 s, so that a worker that is down shows there.
A commit takes 545,000 gas (median of the last 60 on mainnet up to 2026-12-25,
estimated for the attestor as sender, whose check takes 130,000 of them): 0.0011 0G
at 2 gwei, and 0.55 0G on the testnet at 1,000 gwei. An agent that commits at all does so
once on a median day, 20 times at most (14 days up to 2026-12-25, 233 commits of 107
agents). With `ATTESTOR_PQ_DATA_KEYS_ENABLED` every commit writes the longer sealed
keys again, about 1.1M gas more with six entries, three times the median: it counts as
three commits. The start that moves an agent to such keys takes about 6M gas and counts
as eight, so raise `ATTESTOR_SAVES_A_DAY` before you switch it on (250 agents use up
2,000 with the move alone).

Every save writes new files into the agent's storage account and overwrites none, and
whoever pays for the account pays for all of them. Once an hour the worker
(`crates/worker/src/clean_up.rs`) deletes those that nobody needs any more, with a key of
its own in the account that can do nothing else. A file goes when

- the agent's newest save is the version on chain, and none is open;
- neither that version nor the 5 different ones before it name the file;
- for 24 hours no version has named it and no commit has told it;
- no clone uses a version that names it. `deployments.source_versions` of the clone keeps
  those: the version it was made from, written before its mint goes out, and each one it
  was given the keys of for a merge. A version that any other agent's row names stays,
  whatever source that row has.

`agent_files` has two more columns: `going`, when a file was marked, and `gone`, since when
it is deleted. A mark is set under the lock that a commit takes, before the storage is
asked. It stays when there was no answer, and the next pass asks again. When the storage
does not serve the account (nobody pays), the marks of that pass come off. A
commit that names a marked file gets `409 files_gone`, and the container uploads that
content anew. What an account holds is told without the files that are `gone`.

Upgrading from a release without `wallet_transactions`: do it while none of the wallet's
transactions is pending (`cast nonce <wallet>` and `cast nonce <wallet> --block pending`
are the same). This one does not know the calls of the former image: one that hangs holds
up every commit for about 20 minutes and is then given up.

Going back to a release without the table `first_data`: first wait until the storage has
everything: `SELECT count(*) FROM first_data JOIN deployments USING (seal_id) WHERE
stored_at IS NULL AND agent_id IS NOT NULL` is 0. The former image neither brings that data to the storage nor serves it, and an agent whose data is not
in the storage does not start.

Upgrading from a release that encrypted job payloads: drain the queue first.
Stop the api and indexer services so no new jobs arrive (the indexer resumes
from its checkpoint, so no event is lost) and leave the worker running. That
earlier worker logs `claimed job` when it starts a job and logs only failures
(`job failed`), so the queue is drained once no `claimed job` line has
appeared for longer than a job can run: allow 15 minutes, and more when the
last job claimed is a deploy with several iData entries (each upload has a
750 s budget). Where the database is reachable,
`SELECT count(*) FROM jobs WHERE status IN ('pending','running')` returning 0
confirms it. Then upgrade. A job written by the earlier release cannot be
decoded: a pending one is failed at claim (`undecodable job payload`) and a
running one is reaped (`job reaped` with no `seal_id`), both without settling
its deployment, which then stays `deploying` and needs a redeploy. From this
release on, the worker logs `job done` or `job failed` after every
`claimed job` line (or the reaper logs the job as reaped), so a later drain
can be read from the worker log alone.

### Rolling out AgentDNA 0.4

0.4 changes the provider certificate (v3), the attestor TLS statement and the
`/provision` request together, with no compatibility for the previous
versions: every agent needs a new container. Run the steps in order and do not
go on until each check passes.

Before step 1, the attestor, sealed and provider images you are about to roll
must be the ones that passed the release test plan on dev, built from the
release heads: record their digests and roll exactly those. The roll in step 4
is one-way and the first live provision is step 5, so a change that has not run
on dev would first meet the live provider with every agent already offline.

1. **Image.** Build the sealed image (`sealed/images/harness/Dockerfile`),
   register it as a provider snapshot and list its image hash on the trust
   registry
   (`list(keccak256("image"), <hash>)` on the TrustRegistry from AgenticID
   1.4.0, scheduled through the environment's Timelock, which owns the
   registry — mainnet waits 1 day; `addValidFrameworkHash` on AgenticID
   before it). The image carries no sealed and no harness package:
   build both from its Dockerfile (the export commands are at the top of
   `sealed/images/harness/Dockerfile`), attach both files to the `artifacts`
   release of `0gfoundation/0g-agentic-id`, each named by its sha256, and
   list their hashes (`keccak256("sealed")`, `keccak256("harness")`) before
   any container of the image boots: until then it runs nothing. Check:
   `isValidFrameworkHash(<hash>)` returns `true` for the image,
   `isListed` returns `true` for the sealed and harness hashes, and
   `https://github.com/0gfoundation/0g-agentic-id/releases/download/artifacts/<sha256>`
   serves both files.
2. **Configuration.** Before the attestor is rolled in step 4, point
   `ATTESTOR_SANDBOX_SNAPSHOT` and `ATTESTOR_FRAMEWORKS` at the new snapshot
   (`ATTESTOR_FRAMEWORKS=0g-harness:<the new snapshot>`). An entry naming
   `dsh` (testnet has `dsh:0g-sealed-dsh`) or a retired framework stops the
   api, worker and indexer at startup. Check: after the roll, `GET /config`
   lists `0g-harness` with its new snapshot.
3. **Pause and drain.** Announce a window in which owners neither deploy nor
   reset: creates fail while the provider and the attestor run different
   versions, in either order. Say in the same announcement that every agent
   goes offline when the provider rolls in step 4 and stays offline until its
   owner resets it after step 7. Drain the job queue as described above.
4. **Roll the provider and the attestor** in that window. Check:
   `GET <provider>/api/attestor-tls` answers 200,
   `GET <ATTESTOR_URL>/attestor-tls?provider=<provider signer>` answers 200, and
   the api log shows `attestor tls self-check: provider statement verified`.
   The self-check runs once, when the api starts: if the attestor came up
   before the provider served the statement, it logged
   `attestor tls self-check: no valid provider statement` instead. Then the
   relay request above loads the statement and logs
   `attestor tls: provider statement refreshed`, which passes the check too
   (restarting the api reruns the self-check). A provider error `attestor instance requires explicit re-authorization`
   means its attestor instance pin is stale: re-authorize the instance as the
   sandbox provider's `docs/APP_IDENTITY.md` describes before going on.
5. **One reset.** Reset one agent and wait for `running`. Use the 0.2.2 CLI, and also each other client owners reset
   from: the embedded console where it is served (a headless attestor,
   `ATTESTOR_CONSOLE_ENABLED=false`, serves none) and any web frontend. Each
   client builds its own create request, which must name the provider
   (`provider`, from `GET /config` `sandbox_provider_addr`) and the
   0g-harness image (from `GET /config` `frameworks[]`). Without the provider
   the worker refuses the create (`owner envelope targets another provider`).
   The sealed log shows `attestor tls: statement accepted` and
   `OK   status reported`. A refused provision is in the api log
   (`provision rejected`) and is the reason on the agent's container stage.
6. **Publish the SDK.** The first CLI for AgentDNA 0.4 is `@0gfoundation/0g-agentdna` 0.2.2
   (from 0.4.0 its version follows the release).
   The versions already on npm (0.2.0, 0.2.1) predate it: their `reset` can
   report `running` from the AgenticID 1.3 container before the worker has replaced
   it, and their deploy wizard does not limit 0g-harness agents to models
   with tool use. Publish 0.2.2 and its compatibility package in the
   [release order](../sdk/typescript/MIGRATION.md#release-order) under the
   `next` dist-tag. Dist-tags are shared by every network, and `latest` is
   what a plain install and, before 0.6.1, `0g-agentdna update` pick up, so
   `latest` stays on the version networks still on AgenticID 1.3 use (mainnet
   until its own 0.4 rollout)
   and moves to 0.2.2 only when every network runs 1.4. On the network being
   rolled, set `ATTESTOR_CLI_LATEST=0.2.2` and an `ATTESTOR_CLI_NOTES` line
   telling CLI owners to run `npm install -g @0gfoundation/0g-agentdna@0.2.2`
   before they reset (`update` would install `latest`), and restart the api.
   Check: `npm view @0gfoundation/0g-agentdna dist-tags.next` prints `0.2.2`,
   `dist-tags.latest` is unchanged, and `GET /config` shows
   `"cli_latest":"0.2.2"`.
7. **Announce.** CLI owners install 0.2.2 (`npm install -g @0gfoundation/0g-agentdna@0.2.2`).
   Name that install command in the announcement: a CLI before
   0.2.2 prints `update available … 0g-agentdna update`, and `update`
   installs `latest`, not 0.2.2. The CLI needs Node.js 18 or later; on Node 16
   it stops with `fetch is not defined`. Then owners reset
   their agents. Every agent whose container predates 0.4 has been offline
   since step 4 and shows `stopped`, and a reset is the only way back: a
   resume (`/start` with `start`) of a sandbox created before 0.4 is refused
   with 409, because that runtime cannot provision. Owners
   acknowledge the provider again (SDK `ack()`) if the preflight asks. Ask
   owners to spread their resets: a reset not started within about 150 s of
   being signed is dropped and leaves the agent as it was, and the console
   shows `reset refused: the request ran out before its turn came; sign it
   again`. Attestor releases
   before this one show `request expired before it ran — sign it again`
   instead. The 0.2.2 CLI keeps
   waiting for the new container until its limit, then says the agent did not
   come online and to run the reset again.

   The provider's roll in step 4 archives every running sandbox, so every
   agent whose container predates 0.4 is down from then on. Once its
   heartbeat is 15 min old, the sweep finds its sandbox archived and marks it
   `stopped`. Its committed state on chain and in storage is kept, and a
   reset brings it back. A container created before 0.4 that is still running
   (one the provider did not archive) cannot report either: the 0.4 attestor
   refuses its status reports (their token format predates 0.4). The sweep
   then acts only on the provider's answers for it (deleted, `error`, stopped
   or archived) and leaves it `running` otherwise; it never probes or deletes
   it for being unreachable.

**Rolling back.** The 0.4 attestor is one-way: its schema drops columns an
AgenticID 1.3 attestor reads (`inference_provider_registry.acceptance_mac`,
`deployments.container_pubkey_mac`), so an AgenticID 1.3 attestor started on the same
database fails to read the provider registry, and finds `dsh` rows renamed
to `0g-harness`; it also cannot verify the v3 certificates of the containers
0.4 created, and cannot decode 0.4 jobs. If a
check fails, fix forward with that step's remedy rather than redeploying the
AgenticID 1.3 image.

### Announcing a release

Every release that ships new images gets an entry in each environment's
release file (`ATTESTOR_RELEASES_FILE`; `docker-compose.yml` mounts `./releases`
at `/etc/attestor/releases`). The file is generated, never written by hand:

- **What changed and what owners should do** is the version's section of
  [`CHANGELOG.md`](../CHANGELOG.md), in English, written in the pull request
  that sets the version number. Its first line is the one-line summary the CLI
  shows.
- **When and which images** differ per environment and live in that
  environment's parameters file, [`releases/<env>.json`](../releases)
  (`testnet`, `mainnet`): per version, `published_at` and `migrate`. A dev
  test release uses a parameters file kept with the dev deployment.
  Image hashes and dates are public (the hashes are on the trust registry), so
  they are reviewed in pull requests like the notes.
- `node attestor/scripts/release-entry.mjs --changelog CHANGELOG.md --params
  releases/mainnet.json --min-days 30 --out <host dir>/releases/releases.json`
  joins the two (`--min-days 14` on testnet; `node --test
  attestor/scripts/release-entry.test.mjs` tests the script). It refuses a version still headed
  `(unreleased)`, notes over 4000 bytes, and a transition period shorter than
  the minimum unless the entry is urgent. With `--out` it writes a temporary
  file in the same directory and renames it over the target: the attestor
  reads the file again when its modification time, size or inode changes, and
  a mounted directory, unlike a mounted single file, shows the renamed file.
  A test release with no changelog section may carry its own `notes` in the
  parameters file.

The generated file:

```json
{"releases": [
  {"version": "0.5.0", "published_at": "2026-11-20T00:00:00Z",
   "notes": "Layered runtime (…), owner credentials, …\n\n- Runtime: …",
   "migrate": [
     {"framework": "0g-harness", "image_hash": "0x…", "until": "2026-12-20T00:00:00Z"}
   ]}
]}
```

- `migrate` lists the images the release replaces, each with its framework
  and `until`, the end of its transition period. Agents on an old image keep
  running until then; owners are told to reset them onto the new image (their
  persona, skills, settings and memory stay; the conversation starts fresh).
- `published_at` is at or after the moment the new images become the default
  (`ATTESTOR_FRAMEWORKS` / `ATTESTOR_SANDBOX_SNAPSHOT`, read at the attestor's
  start): an owner who resets on the notice must land on the new image. An
  entry with a future `published_at` stays hidden until then, so the entry can
  be written ahead.
- `version` is 1-64 of `A-Z a-z 0-9 . _ + -`, and a published one is never
  renamed: emails are sent once per owner, version and kind, so a renamed
  version is emailed again.
- The transition period is at least 30 days on mainnet and 14 on testnet; the
  deployer sets `until` accordingly (the attestor does not check it). The old
  image is delisted no earlier than `until`. `urgent: true` marks an image with
  a security problem, which may be delisted earlier; send a separate notice
  when that happens. For an image listed by several releases, an urgent entry
  counts first, then the earliest `until`.
- A file that does not parse, or is removed, is logged and its last good
  content is kept; to withdraw every notice, write `{"releases": []}`.
- Owners hear about it in three places: the CLI (once a week, every day in the
  last 7 days, with the agents to reset), the owner tier of `GET /deployments`
  (`migrate`), and, where the attestor sends email, an email when the release
  is out and one in the last 7 days of each transition period. Emails go to
  the agent's live on-chain owner; one that fails is sent again by the next
  hourly sweep.
- A CLI from before release notices shows none of this; it shows only the
  update hint (`ATTESTOR_CLI_LATEST`, `ATTESTOR_CLI_NOTES`, once a day). So the
  same release sets both, and the `ATTESTOR_CLI_NOTES` line names the end of
  the transition period and the reset, for example: `AgentDNA 0.5.0: run
  0g-agentdna update; agents on 0.4 images keep running until 2026-12-20,
  reset them before then`. Email reaches owners whatever their CLI version.
- `0g-agentdna update` installs the version `ATTESTOR_CLI_LATEST` names once
  that exact version is on npm, whatever its dist-tag, or npm `latest` when
  that is newer. The update hint shows `ATTESTOR_CLI_LATEST` when it is a
  valid version newer than the CLI, from the attestor's restart on; `update`
  installs it only once it is on npm. A CLI before 0.6.1 installs npm
  `latest` instead: while `latest` still names the previous version (the
  `next` dist-tag of [RELEASING.md](../RELEASING.md) §4), the
  `ATTESTOR_CLI_NOTES` line tells owners to run
  `npm install -g @0gfoundation/0g-agentdna@<version>` with the exact
  version (`next` is shared by every network and can move past this one's).
- The sealed program and the official harness package need no entry: agents
  switch to the newest listed version by themselves when the old one is
  delisted.
- After the image is delisted, an agent still on it keeps running until its
  container next boots; that boot's provision is refused with `recorded image_hash not in validFrameworkHashes: the image
  was retired; reset required`, which the owner sees as its failure reason.

## Workspace

```
attestor/
├── Cargo.toml                Rust workspace
├── crates/
│   ├── shared/               types / traits / chain / sandbox / crypto / repo / mocks
│   ├── api/                  HTTP + WS server + static web/ assets
│   ├── worker/               async tasks + the 60s sweep loop
│   └── indexer/              on-chain event listener
├── scripts/                  e2e / verify-agent / regression test scripts
├── version-meld/             vendored crate fix wired in via [patch.crates-io] (Cargo.toml; the Dockerfile copies it into the build)
├── docker-compose.yml        api / worker / indexer / postgres full stack (`x-tapp: data: encrypted`; Postgres unpublished)
├── docker-compose.dev.yml    local overlay: publishes Postgres on 127.0.0.1:5432 for host-run binaries
├── Dockerfile                one image shared by the three binaries (cargo build --release, multiple entry points)
└── .env.example              all runtime configuration
```

## Local development

Containerized (recommended; matches production):

```bash
docker compose build                                # rebuild all three binaries
docker compose up -d                                # bring up postgres + the 3 attestor binaries
docker compose logs -f attestor-api                 # tail api logs
```

Postgres is reachable only on the compose network; nothing publishes it to
the host.

Heads-up for local builds: the compose file sets `pull_policy: always`
and `image:` defaults (`ATTESTOR_IMAGE`) to a VPC-internal Aliyun
registry tag. Outside that VPC the default registry is unreachable, and
where it *is* reachable, `up -d` re-pulls the registry image over the
tag `docker compose build` just produced. To actually run your local
build, set `ATTESTOR_IMAGE` to your locally-built tag (one the registry
can't serve) or override `pull_policy` before `up -d`.

Bare-metal (for dev/debug):

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres   # Postgres only, on 127.0.0.1:5432
cp .env.example .env && vim .env                    # fill in real chain / app_id / addr
cargo run -p attestor-api    # one terminal
cargo run -p attestor-worker # another
cargo run -p attestor-indexer# third
```

## HTTP interface

Grouped by category.

### Static / UI

| Path | Purpose |
|---|---|
| `GET /` | Embedded deploy-console SPA |
| `GET /static/ethers.js` | Embedded ethers.js asset (lets the frontend avoid a CDN) |
| `GET /avatar/default.svg` | Default agent avatar (deterministic pixel art, shown in the deploy preview) |
| `GET /avatar/:seed.svg` | Avatar derived from a 32-byte hex seed (used by agent cards, etc.) |

When `ATTESTOR_CONSOLE_ENABLED=false` (headless mode), `GET /` and
`/static/*` return 404 — only the avatar routes and the HTTP API below
stay up.

### Health / config

| Path | Purpose | Auth |
|---|---|---|
| `GET /health` | Process-level liveness probe | — |
| `GET /config` | Public config the frontend needs (chain RPC, contract addresses, appId, snapshot, etc.) | — |
| `GET /releases` | The published release notices, newest first: `version`, `published_at`, `notes` (and `notes_zh`), and `migrate`, the images each release replaces with the end of their transition period (`until`, `urgent`). See [Announcing a release](#announcing-a-release) | — |
| `GET /inference/providers` | Versioned provider registry; `?version=N` reads verified accepted history for stop/start route continuity. Built-in seed is version 0 | public |
| `PUT /admin/inference/providers` | Publish the full registry through HTTP; Postgres history + compare-and-swap, no SSH/restart. See [operator workflow](../sdk/typescript/PROVIDERS.md) | current attestor Tapp owner signature (EOA/EIP-1271) |

### Lifecycle

The NFT owner can appoint one runtime operator over a minted agent with one signed `AgenticID.Operator.v1` grant. The operator creates, funds and controls its own sandbox and may start, stop and (with `allow_recreate`) replace it; no other route accepts the grant. `PUT /operator` and contract calls stay owner-only. Day-to-day control runs on delegation records (`AgenticID.Delegation` v1, see [delegations](../docs/delegations.md)): a `session` record is the owner's browser, an `operator` record is a platform acting for the owner on the listed agents. See the [runtime operator API](./OPERATORS.md) and the [SDK workflow](../sdk/typescript/OPERATORS.md).

| Path | Purpose | Auth |
|---|---|---|
| `POST /deploy` | User deploys an agent. `i_data` needs no `framework` entry: the row records the first `ATTESTOR_FRAMEWORKS` entry (`deploy_framework`, `crates/shared/src/i_data_validate.rs`); LEGACY(framework-migration): an entry, when present, must appear once and name a served framework (`400` otherwise). A sandbox envelope whose `env` carries any key but `API_KEY` / `SEAL_SECRET_ENV` is a `400` naming the key. The container is created as soon as the mint is sent. With `await_credentials: true` (signed with the rest) its first `/provision` waits for the agent's credential set, until 60 seconds after the worker took the deploy: the SDK stores the model key there right after the deploy is accepted. With `await_storage_card: true` (signed too; `GET /config` says `storage.deploy_awaits_card` where it counts) it waits until the agent's storage card is in force, 20 seconds at most, so the first run keeps its data on 0G Storage | owner EIP-191 + sandbox envelope EIP-191 |
| `POST /clone` | Source owner mints a brand-new agent for another owner, reusing the source's on-chain iData (dataKey re-sealed to a fresh agentSeal); lands Offline for the new owner to bring online. Mints through CloneGate `cloneFrom` with `caller` = the verified owner, so the clone's source is recorded on chain (CloneGate 1.2.0+; against an older or unset gate, through `registerWithSeal`). Contract mode (a buyer, judged by the source's clone policy) also mints through `cloneFrom` | owner EIP-191, verified against the **live on-chain `ownerOf(source)`** (not a self-declared owner); contract mode: the buyer's intent + the live policy |
| `POST /start` / `/stop` / `/retry` / `/reset` | Lifecycle actions on an existing agent. A `start` (resume) is `409` unless the agent's current boot ticket was issued for the deployment's sandbox: a sandbox created before AgentDNA 0.4 (no boot ticket, or one without an issue time), or the previous sandbox a reset leaves on the row when its create fails, cannot provision, so the agent needs a reset. A create (`reset`, `retry`, a first `start`) of an agent whose deploy failed completes the deploy first: it stores the data and mints again where needed. A `start` or `stop` whose envelope `resource_id` is not the deployment's current sandbox is `409` too (the API and the worker both check), so a sandbox id kept from before a reset is never started or stopped in the agent's name. A create envelope (a reset, a first-provision `start`, a `retry`) whose `env` carries any key but `API_KEY` / `SEAL_SECRET_ENV` is a `400` naming the key, before any job is queued | owner or operator envelope: `start` resumes (`start`), `stop` (`stop`), `reset` and any create that replaces an existing sandbox (`recreate`), a create of the first sandbox (`start` or `recreate`). `/retry` takes a create envelope signed by the current owner; `401` without one, whatever the body's `owner` field says. A delegation record holder signs `POST /start` (resume) and `POST /stop` envelopes and presents the record headers: both run under the attestor's app identity and need the owner's sandbox grant (`409 sandbox_grant_missing` without it — the grant must carry the `start` action for a start and the `stop` action for a stop); create, reset and retry never accept a record. Each wallet controls its own sandbox |
| `GET /operator` / `PUT /operator` | Read public grant metadata (`seal_id`, live owner, `operator`, `version`, `expires_at`, `allow_recreate`, `checkpoint`); appoint, update or revoke the operator (`AgenticID.Operator.v1`: `allow_recreate` names recreate permission) with a versioned owner signature over a chain checkpoint. An invalid directive is `400`. A grant update retires the current boot and queues old-sandbox cleanup | public GET; PUT requires the live NFT owner's EIP-191 signature; see [operator API](./OPERATORS.md) |
| `GET /settings?seal_id=0x…` | Owner reads the agent's configuration document and its current `version` (the base for the next write). The document is the owner's, so it is in no public tier — this is the only way to read it. The response also carries `confirmed_version` / `attempts` / `fallback_active`, so a client can tell the owner their last push did not boot, the agent is running the previous document, and pushing again is the retry | owner EIP-191 over `AgenticID.Settings.v1:0x<sealId>:<ts>:<base version>` in `X-Auth-Message`, verified against the **live on-chain owner**, or the same signed by the operator holding `settings` |
| `POST /settings` | Owner writes the agent's ONE configuration document. attestor stores it as an OPAQUE blob — it never parses, validates or logs the contents, so widening the settings vocabulary never touches attestor. Not on chain: configuration is re-suppliable, memory is not. Compare-and-swap: a stale base version is 409 with `current_version`, so a captured request cannot reinstate a superseded document and two clients cannot silently overwrite each other | owner EIP-191 over `AgenticID.Settings.v1:0x<sealId>:<ts>:<base version>:<sha256 of the document>` in `X-Auth-Message`, verified against the **live on-chain owner**, or the same signed by the operator holding `settings` |
| `GET /storage/account?seal_id=0x…` / `POST /storage/account` | How an agent's storage is paid ([docs/storage-accounts.md](docs/storage-accounts.md)): the card in force, its amount a month, this month's use, what the storage account holds and may hold, the offers nobody has taken and whether the agent needs a card (`needed`: without one it cannot start). `POST` makes the storage account when there is none and answers as the read | owner EIP-191 over `AgenticID.Storage.v1:0x<sealId>:<ts>:<what>` in `X-Auth-Message`, `<what>` being `read` or `open`, verified against the **live on-chain owner** (before the mint, the owner the deployment row records), or the same signed by a `session` record's holder listing `settings` |
| `POST /storage/account/accept` | Takes one offer in the owner's name; the offer's id is in the message (`accept-<id>`), so a captured request takes that offer and no other. A live card of the owner's may be replaced with their wallet's signature only (`403 wallet_signature_needed` for a login) | owner EIP-191 over `AgenticID.Storage.v1:0x<sealId>:<ts>:accept-<offer id>`, verified against the **live on-chain owner**, or the same signed by a `session` record's holder listing `settings` |
| `POST /storage/notices` | The operator's two steps, once for a network: without `code` the storage service mails a sign-in code for the notices user (`202 {"ok":true}`), with it the address is bound (`204`). The address is never stored, logged or answered. Body as `/admin/inference/providers`: `{"document", "signature"}` | EIP-191 over `AgentDNA.StorageNotices.v1:<sha256 of the document, hex>` by the attestor tapp app's owner |
| `GET /credentials?seal_id=0x…` | The owner reads the agent's credential set (definitions; values only as ciphertext sealed to the agent), its writebacks, and the ownership epoch the next set must be signed for. One set per agent, the owner's; a `session` record listing `credentials` reads the same. See `sealed/CREDENTIALS.md` | owner EIP-191 over `AgenticID.Credentials.v1:0x<sealId>:<ts>:0`, verified against the **live on-chain owner**; before the mint, against the owner the deployment row records; or the same signed by a `session` record's holder (the record must be owner-signed, present in `X-Delegation-Record`/`-Signature`, list `credentials`, be unexpired and unrevoked) |
| `POST /credentials` | Stores a new credential set. The EIP-712 `CredentialSet` must be signed by the agent's owner — a set signed by any other wallet is `403 owner_signature_required` even when the request comes with a valid record. Compare-and-swap on the stored version (409 with `version`, `owner_epoch`); writebacks of entries the new set keeps with `writeback: true` carry over | owner EIP-191 over `AgenticID.Credentials.v1:0x<sealId>:<ts>:<base version>:<sha256 of the body>`, verified against the **live on-chain owner**; before the mint, against the owner the deployment row records; or the same signed by a `session` record's holder |
| `GET /credentials/pending` | Pending credential-request counts of every agent the signer owns (each checked against its live owner; a `session` record listing `credentials` reads the same counts) | owner EIP-191 over `AgenticID.CredentialsPending.v1:<owner>:<ts>`; a `session` record's holder signs the same message and presents the record |
| `GET` / `POST /credentials/notify` | The owner reads or sets (`{"email": … | null}`) the address emailed as [Owner notifications](#owner-notifications); a `GET /credentials/notify` answer also tells whether the notifier is configured | owner EIP-191 over `AgenticID.CredentialsNotify.v1:<owner>:<ts>`; the GET accepts a `session` record listing `status` presenting the record headers; the POST is the owner's own signature only |
| `GET` / `POST` / `DELETE /sandbox-grant` | The owner's sandbox-provider grants, relayed to the provider. `GET ?owner=` is the public lookup (grantee and current grant). `POST` takes `{"sandbox_envelope": …, "body": "…"}` and `DELETE` takes `{"sandbox_envelope": …}`; both envelopes are request-bound — `action` `POST:/api/grants` / `DELETE:/api/grants/<grantee>`, `body_sha256` of the exact body forwarded (zero bytes for the delete), `provider` naming the destination — and a legacy verb action answers 400 `request_binding_required`. Every sandbox call the attestor signs with its own app identity (the record-authorized start and stop, admin deletes, any other `HttpSandbox` call) is request-bound the same way: `METHOD:path[?query]` and the body hash | owner-signed EIP-191 envelope |
| `POST /sandbox-account` | A wallet asks which 0G account pays for what it orders at the sandbox broker, and how that account stands. Takes `{"sandbox_envelope": …}`, request-bound: `action` `GET:/v1/account`, `body_sha256` of zero bytes, `provider` the broker's `signer` from `/config`. The broker's status and body come back as they are; 403 `unknown_key` means the wallet has no 0G account. See [docs/sandbox-broker.md](docs/sandbox-broker.md) | the wallet's own envelope |
| `POST /probe` | Synchronous liveness probe; flips unreachable containers to `Failed` and preserved-but-not-running sandboxes to `Stopped` (resumable) | none |

### Container handshake (agent runtime → attestor)

| Path | Purpose | Auth |
|---|---|---|
| `GET /provision?seal_id=…` | Returns `{"generation", "certificate_required", "layered", "hybrid_kem"}`: the enabled boot generation (never its ticket), whether no container key is recorded yet so the next boot must send its certificate, and whether this attestor runs the layered flow (`sealed/LAYERS.md` §10) and answers a claim that names a one-time ML-KEM key in the hybrid form — both always true. `403 no authorized boot; reset required` without an enabled authorization | public metadata |
| `GET /attestor-tls?provider=0x…` | Relays, byte-identical, the latest statement in which the sandbox provider signs this attestor's TLS SPKI pins (EIP-712 `AttestorTLS`, fetched from the discovered provider's `/api/attestor-tls`). Before serving, the attestor checks the provider signature, the lease (at most 300 s) and that its own TLS key is pinned; it refreshes 60 s before expiry, serves a statement until 15 s before it expires (sealed needs more than 5 s left), and consults sandbox discovery only for that refresh, so a discovery renewal or outage does not hold or fail a request the cache can answer. Each new statement is logged; the api fetches one at startup and logs the result. Unknown provider → 404; no valid statement → 503 with `Retry-After: 5`. Always `Cache-Control: no-store`. sealed pins every later attestor connection to these pins | public |
| `POST /provision` | Container receives ECIES-encrypted `agentSeal_priv`, owner settings, the owner's credential set (`encrypted_credentials`: `{document, owner_epoch}`, with the container's writebacks merged in, only for the current ownership), an opaque per-boot status token (`encrypted_status_binding`, plaintext `{"token":"<64 hex>"}`; only its SHA-256 is stored, beside the settings version and digest actually served) an unencrypted `owner_since` (unix seconds the live owner acquired the agent, 0 when never transferred). `"commits":"attestor"` when the attestor sends the agent's commits, and only then, for an agent with a storage account of its own, `encrypted_storage` (the keys of 0G Storage v2, encrypted to the container, `sealed/ARCHITECTURE.md` §5; for a new container also `files`, the account, hash and size of what the agent's newest version consists of, up to 512 files and 16 MB, so that it reads them all at once; `files_ahead: true` when the attestor is reading them already, for `POST /agent/files`); `commit_block` is the block of the last commit it sent for the agent: a chain node that is behind it shows an older version. `lost` says why the container before may not have got everything saved; with `last_word`, what that container said at its end, it holds only when an entry on chain is not one of those named there. While a commit of the agent is open, or after a reset the old container's last one may still come, the request waits up to 10 s before anything of the boot is counted, then answers `503 commit_running`, which sealed retries and the row shows as `container_status`; so what a boot reads from the chain is final. After a container that saves by itself (sealed from before AgentDNA 0.7) it waits 15 s from the end of that boot, since nobody hears of its last save; `commit_block` is then the newest block after that wait, for a boot that ended within the last 5 minutes. `503 credentials_awaited`: the owner's model key is awaited (`await_credentials` of `POST /deploy`), up to 20 s in each request. `owner` is the live owner this boot was checked against: a chain node that shows another one is behind. `first_data` names the files `GET /first-data/:root` serves for this agent, and for the source of a clone. An agent whose data is on 0G Storage v2 gets `503 commits_off` where the attestor may not commit: nobody could save for it. **First boot** sends its v3 certificate (`certificate`: the `SANDBOX_SEAL_ATTESTATION` object, EIP-712 `ImageAttestation` signed by the provider key). The attestor requires the discovered provider instance as signer and scope, an issue time from 300 s before the boot ticket up to now + 300 s, an image in `validFrameworkHashes`, and the key the provider reported for the sandbox this attestor created under the current ticket (`401 certificate is not for the sandbox this attestor created; reset required`), then records container key, image and provider instance. **Later boots** send no certificate: the recorded key must sign the boot claim, the recorded provider instance must still be the discovered one (`403 provider instance no longer trusted; reset required`) and the recorded image still allowed (`401 recorded image_hash not in validFrameworkHashes: the image was retired; reset required`). No record and no certificate → `409 certificate_required`; a certificate for another key → `403 container key differs from record; reset required`. Every request carries the owner-authorized ticket, generation and a container-key boot claim with a strictly newer `boot_started_at`; 409 until create bookkeeping is persisted. Rejected requests never delete containers; a 401/403 for the authorized boot is logged (`provision rejected`) and recorded on the row as its refusal while that generation is current; the container stays `submitted`, and the provision deadline ends it with that refusal as the reason. The next accepted boot or a new container's ticket clears it. Repeated unconfirmed boots fall back to last-known-good (retries by the same boot and the initial handoff to the owner-pinned sealed within the same generation count as one attempt). **Layered flow**: a container whose loader started sealed adds `sealed_hash` (`0x` + 64 hex) and signs it into its claim (`ProvisionBoot.v2:…:<sealed hash>`); the trust registry's sealed list must hold it. One it does not hold is a `403` that is noted as `last_provision_error` but does not take the agent offline: sealed moves to the newest listed version and claims again under the same generation. `sealed_hash` on a chain without a trust registry is a `503`. A claim without one (`ProvisionBoot.v1`) is an image without the loader and is served as before (`crates/shared/src/legacy.rs`) | provider-signed certificate (first boot) or recorded container key + owner-authorized ticket, generation and container-key boot claim |
| `GET /first-data/:root` | The encrypted content of one file of an agent's first data, as it goes to 0G Storage (`docs/sandbox-lifecycle.md`, "First data"), until a day after the storage has it; then `404`. The container checks it against the hash on chain and reads the storage when it does not fit | public: what the storage serves to everybody |
| `POST /agent/files` | The files of the agent's newest version that the attestor reads from 0G Storage v2 ahead of a new container (from the accepted `/reset`, or the `/start` that creates one): `{"seal_id", "status_binding", "agent_seal_signature"}`. `200` is a stream in the order in which they are ready: for each file one JSON line `{"account","chunk_size","hash","size"}`, then its `size` bytes as they lie in the storage, encrypted to the agent. A file that could not be read is left out. The container checks each against its hash and reads the rest from the storage itself. Read ahead are at most 128 MiB for all agents together, 32 files of one agent at a time, and they are kept for 3 minutes. `404` nothing was read ahead, `400` malformed, `401` signature, `403` another boot is the current one | agentSeal raw-keccak signature over `AgentFiles.v1:0x<seal>:<sha256 of the status token>` + status token of the boot |
| `POST /status` | sealed heartbeat/status (`StatusReport.v2` canonical; `StatusReport.v3` appends the count of credential requests waiting for the owner, stored per seal: a rise emails the owner when notifications are configured). Signature covers the status token hash and applied settings digest; one transaction checks the token is the current boot's and updates stage, liveness and exact-version confirmation. Only a `running` / `warning` report whose applied digest equals the digest that boot was served promotes settings. Stale instances are ignored; errors leave settings unchanged. The report's level and reason (`error_detail`) are kept on the row as `container_status` | agentSeal raw-keccak signature + current status token |
| `POST /agent/commit` | sealed asks whether a save would be taken, and hands one in: `{"payload", "status_binding", "agent_seal_signature"}`, the payload being a JSON text. The question `{"v":1,"seal_id","agent_id","ask":true,"last"}` changes nothing (with `"over":{"stored":{"<role>":["<hash>",…]}}`, an object of 8,000 bytes at most, it says that this container saves nothing more, so that nobody waits for it, and under which hashes what is on its disk is stored, `""` for a role that needs no entry; with `"left"`, up to 300 characters, why something could not be handed in); `200 {next_in, block, held_bytes, max_bytes, open}`: seconds until the next save is taken (0: now), the block of the last one done, what the agent's storage account holds and its card pays for (only with an account; for an agent whose last report was `storage refused: full` the card is read anew first, once a minute at most, so an amount raised at the account service counts at its next try), and `open: true` while an earlier save is still under way that this one would replace or follow. The save `{"v":1,"seal_id","agent_id","base","block","entries":[{"description","hash"}],"sealed_keys","files":[{"account","hash","size"}],"loose":[…],"last"}`: `base` is the version it was made from, keccak256 over the dataHashes of all entries on chain, in order, and `block` a block by which the chain had it, so that no older node is believed. `files` names every file on 0G Storage v2 that the entries consist of, `loose` those the container has uploaded that no version names, all in the agent's own account. `again` (`[{"hash","mark"}]`) names those of them that the attestor has called `gone` and the container has seen or uploaded there since, each with the mark it was told. `last` marks the save of a container that is told to stop: up to ten ahead of the pace and above the agent's share of the day, outside the total, once per boot, taken while another one of that container is open, and for 60 s after the attestor has ended that boot. Waits up to 20 s for the transaction, not at all for a last one: `200 {commit, tx_hash, block}` (`tx_hash` null: nothing had to change on chain), `202 {commit}` taken and still under way; with `held_bytes` and `max_bytes` when the save is new and names files. The same payload again, while it is open, gets the answer of the first; after that a last one is told how it ended (200 or 409), and any other is a new save, which costs no transaction when the chain has it; while the pace allows no new one, a save that is done is answered 200 again. `503 chain_behind`: the chain cannot have come as far as `block` yet (10 blocks a second since the newest block of this attestor's node, and 300 more). `409 stale_commit` (the chain is not at `base`), `commit_running` (another one is open), `commit_failed`, `files_gone` with `gone` (`[{"hash","mark"}]`, deleted) and `going` (`["<hash>"]`, about to be) at the top level (the container puts the save together anew), `commits_off` (the contract does not let this attestor); `429 commit_pace`, with `Retry-After`; `413 storage_full` (more than the storage card pays for; never for a save that was taken), `commit_too_large` (also when more than 100,000 files of the account are on record; the worker logs an error every hour from half of that on), or `malformed_commit` for a body above 8 MiB; `400 malformed_commit`, `files_missing`; `403 not_the_current_boot`, for a container of a former owner too | agentSeal raw-keccak signature over `AgentCommit.v1:0x<seal>:<sha256 of the status token>:<sha256 of the payload>` + status token of the boot |
| `POST /merge/keys` | A clone's sealed, before an upstream merge ([`docs/clone-merge.md`](../docs/clone-merge.md)): when CloneGate `mergeAllowed(clone)` says yes, returns the source's current iData entries of the tracked roles (`APPEND_SYSTEM.md`, `skills/`, `memory/`, `memory-public/`) with each data key re-sealed to the clone's agentSeal (so a merge can open roles the source added after the clone). With `block`, the entries and keys as of that block, only if the clone could merge then (`LEGACY(ecies-data-key)`: the version last merged, after the source moved to new data keys). `403` when the source's policy says no, or when the request does not come from the clone's current runtime (the `/status` checks: no sandbox on record, a boot authorized by a previous owner, a revoked operator boot); `400` for an agent with no recorded source | agentSeal raw-keccak signature over `MergeKeys.v1:0x<seal>:<unix seconds>`, within 300 s of the attestor clock |
| `POST /credentials/writeback` | Container stores a value it obtained (a rotated refresh token, an MCP login, the browser's login to a web login's sites), sealed to its agentSeal key, for the next boot. Body `{seal_id, name, writeback}`. Accepted only from the current boot, for an entry with `writeback: true` in the owner's set | agentSeal raw-keccak signature over `CredentialWriteback.v2:0x<sealId>:<name>:<binding>:<boot_id>:<keccak256 of the ciphertext>`, `binding` being `value:0x<64 hex>`, `mcp:0x<64 hex>` or `browser:0x<64 hex>` (`sealed/CREDENTIALS.md`) |
| `POST /settings/seed` | Container hands back a configuration document recovered from a pre-settings chain role, so it survives a recreate. Seed only, and single-use: it lands only while `settings_version = 0`, and is ignored outright when no sandbox is on record (ghost container — every container this agent ever had holds the agentSeal key) | agentSeal signature over `SettingsSeed:0x<sealId>:<sha256>` |

### Read / real-time

| Path | Purpose |
|---|---|
| `GET /deployments` | List current deployments. With `?owner=` and the owner's signature, your own rows also carry the stages, `sandbox_id`, `last_provision_error` with its time (`last_provision_error_at`), `container_status`, and `migrate` when a published release replaces the agent's image (`version`, `framework`, `until`, `urgent`, `state`: `recommended`, `soon` within 7 days, `overdue`). The record headers (`X-Delegation-Record`/`-Signature`) let a record's holder read the owner's rows within the record's `agents` and `status` permission, records of `operator` kind included |
| `GET /deployment/:seal_id` | Single deployment detail (unauthenticated; never carries the settings document, the container record, or iData retry material). `container_status` (`{level, reason, at}`) is the current container's last `/status` report: `phase` shows a `warning` as `running`, so this is where a running agent that cannot answer (for example, its settings give it no model) shows. It is cleared when a new boot is authorized or accepted, and absent until that boot reports. `stamp` changes with the answer: `?wait=<seconds, 20 at most>&seen=<stamp>` is answered as soon as the answer has another stamp, and at the end of the wait otherwise. At most 512 questions wait at a time; one more is answered at once |
| `GET /agent-seal-pubkey?seal_id=` | The agent's agentSeal public key. The SDK (and this console's Restore/Reset) seal the inference key to it (`SEAL_SECRET_ENV`) so the owner's wallet prompt never shows the key (issue #166). Known seal_ids only; cached per seal, with a small bound on concurrent KMS derivations |
| `GET /ws/subscribe` | WebSocket event stream (indexer and worker push through the EventBus) |

Detailed signing canonicals live in `crates/shared/src/auth/`; the v3
container certificate and attestor TLS statement in
`crates/shared/src/image_attestation.rs` and `attestor_tls.rs`, with
known-answer vectors shared with the provider and sealed in
`crates/shared/testdata/`.

## On-chain dependencies

| Contract | Purpose |
|---|---|
| **AgenticID** | NFT mint, iData registration, the image allowlist `isValidFrameworkHash` (read through the trust registry from 1.4.0), and `trustRegistry()`. From 1.5.0 also `update`: the attestor sends the agents' commits when `VERSION()` says so and it is trusted itself, read at most once a minute |
| **TrustRegistry** | The deployer's trust decisions (AgenticID 1.4.0+, found through its `trustRegistry()`): trusted attestors and code lists by kind — `image`, `sealed`, `harness`. Owned by the environment's Timelock (listing and trusting are scheduled, cancellable operations; mainnet delay 1 day, dev/test 0); a guardian key delists and untrusts at once. `/provision` checks a layered boot's sealed program against the sealed list. The attestor only reads it |
| **VerifiedFeedbackRegistry** | Verifies ServeProofs — the agentSeal's EIP-191 version-0x00 signature `keccak256(0x19 ‖ 0x00 ‖ validator ‖ proofHash)`, validator = this proxy — and records TEE marks over the canonical ERC-8004 reputation registry. The attestor never writes to it: it serves the address on `GET /config` and injects it into every new container as `VERIFIED_FEEDBACK_ADDR` (`ATTESTOR_VERIFIED_FEEDBACK_ADDR`); its one read is at worker / api startup, where `getIdentityRegistry()` must equal `ATTESTOR_AGENTIC_ID_ADDR` or startup fails |
| **TappRegistry** | Code-identity and node-signature registry for the three Tapp apps (attestor, 0g-kms, 0g-sandbox-provider), and the EIP-712 `verifyingContract` of the provider's certificate and TLS statement. `/provision` checks the certificate signer and registration scope against authenticated sandbox discovery |
| **SandboxServing** | Sandbox prepaid balance and voucher settlement. The frontend deploy gate requires owner balance ≥ 0.1 OG |

For contract deploy, upgrade, and verify steps, see
[`../contracts/README.md`](../contracts/README.md) §10.

## Key configuration

The full list lives in `.env.example` (~40 active entries, plus a
handful of commented-out optional ones). The
load-bearing ones, grouped:

### Chain

| env | Meaning |
|---|---|
| `ATTESTOR_CHAIN_RPC` / `ATTESTOR_CHAIN_ID` | 0G chain RPC and chainId. The RPC URL is public (served in `GET /config` and printed in agents' boot logs), so it must not embed a credential; see `.env.example` |
| `ATTESTOR_AGENTIC_ID_ADDR` | AgenticID contract address |
| `ATTESTOR_VERIFIED_FEEDBACK_ADDR` | VerifiedFeedbackRegistry **proxy** bound to that AgenticID. Served on `GET /config` and injected into every new container as `VERIFIED_FEEDBACK_ADDR`, the ServeProof validator. Blank or the zero address ⇒ `/config` serves none and containers get an empty value, so they emit no `X-Agent-Proof`; a non-address value fails startup, and so does one whose `getIdentityRegistry()` is not `ATTESTOR_AGENTIC_ID_ADDR` (worker and api read it once at startup). Container env is set only at create, so a change needs each agent recreated (owner-signed `/reset`) |
| `ATTESTOR_CANONICAL_8004_ADDR` | Canonical ERC-8004 IdentityRegistry (optional; auto-derived from chainId — mainnet `0x8004A169…`, testnet `0x8004A818…`) |
| `ATTESTOR_TAPP_REGISTRY_ADDR` | TappRegistry contract address |
| `ATTESTOR_PRIORITY_FEE_GWEI` / `ATTESTOR_MAX_FEE_GWEI` | EIP-1559 tip and fee cap, in gwei (defaults 2 / 10; Galileo needs 1000 / 2000, see `QUIRKS.md` "Gas prices"). When transactions hang, the worker offers up to three times the cap (*The wallet*) |
| `ATTESTOR_SAVES_A_DAY` | The most saves of all agents together that this wallet pays for in 24 hours (default 2000); one that was mined counts once for every 750,000 gas. Above it only containers that are told to stop may save, and one agent gets a fifth of it, 20 at least (*Commits of agents*). Set it to what the wallet can pay in a day |

### Tapp identity + KMS

| env | Meaning |
|---|---|
| `ATTESTOR_APP_ID` | Attestor's own appId registered on TappRegistry |
| `ATTESTOR_KMS_APP_ID` / `ATTESTOR_SANDBOX_APP_ID` | The KMS this attestor derives keys from, and the sandbox provider for deposits. A wallet that pays from a deposit acknowledges the provider's app |
| `ATTESTOR_TAPP_IP` / `ATTESTOR_TAPP_PORT` | Local gRPC endpoint of tapp-server, which provides the stable app signer and per-seal KMS-derived keys (via `material`); production signing/discovery require the local socket. Inside docker, resolved via `host.docker.internal` |
| `MOCK_TEE` / `MOCK_KMS` | Dev mock switches |
| `MOCK_APP_PRIVATE_KEY` / `MOCK_APP_ETH_ADDRESS` | Required when `MOCK_TEE=true`. The priv key must derive the address (validated on startup) |
| `MOCK_APP_SECRET` | Required when `MOCK_KMS=true`. 32-byte hex; all three binaries must read the **same value**, otherwise derived agentSeals diverge |

### Sandbox + SandboxServing

| env | Meaning |
|---|---|
| `ATTESTOR_SANDBOX_PROVIDER_ADDR` | Dev-only override (`MOCK_TEE=true`); production resolves app_signer from sandbox appId |
| `ATTESTOR_SANDBOX_BROKER_APP_ID` / `ATTESTOR_SANDBOX_BROKER_URL` | The sandbox broker's TappRegistry app id and URL, both or neither. When set, an owner may also pay a sandbox from a 0G account: the attestor authenticates the broker's app signer and orders sandboxes on the owner's behalf, and its public provider list tells which providers can host an agent. The URL must be `https` outside `MOCK_TEE`, with no credentials, query or fragment. A broker that is down never keeps api or worker from starting |
| `ATTESTOR_SANDBOX_IMAGE_HASHES` | JSON object, snapshot name → `sha256:<64 hex>`. When a create names a snapshot listed here, the order asks the broker for that image instead of the name, so every provider that advertises the image can host it. For operators: [docs/sandbox-broker.md](docs/sandbox-broker.md) |
| `ATTESTOR_ACCOUNT_URL` / `ATTESTOR_ACCOUNT_SIGNIN_DOMAIN` / `ATTESTOR_STORAGE_V2_RELAYER` / `ATTESTOR_STORAGE_V2_PAYOUTS` | Where an agent's storage is paid from a 0G account, all four or none: the account service, the domain its sign-in texts name, the storage service every key signs its requests to, and the contract that names that deployment (part of what is signed, never taken from the relayer). The two URLs are https, or http to a loopback address. With these set an owner may give an agent a card from a 0G account ([docs/storage-accounts.md](docs/storage-accounts.md)); without them every agent stores as before |
| `ATTESTOR_STORAGE_CARD_MICROS` | What a card is offered with unless its giver says otherwise, a month (default 1,000,000 micro-USD). The card's amount also caps what the agent may hold: 20 GiB a month at 50,000 micro-USD a GiB |
| `ATTESTOR_SANDBOX_SERVING_ADDR` | SandboxServing contract address. The frontend deploy gate uses it to check owner balance ≥ 0.1 OG |
| `ATTESTOR_SANDBOX_ENDPOINT` | Dev-only locator; production uses the authorized on-chain HTTPS URL |
| `ATTESTOR_SANDBOX_SNAPSHOT` | Sealed runtime snapshot new agent containers are created from, named `agentdna-base-<first 8 hex digits of the image digest>`. Point it at the new snapshot when a release changes the image ([`RELEASING.md`](../RELEASING.md) §4) |
| `ATTESTOR_SANDBOX_PUBLIC_PORTS` | Comma-separated public-port allowlist (0g-sandbox#57). When set, sandbox creates carry `publicPorts` so only these ports are publicly reachable; all others fall back to Daytona auth. Must include the agent serve port (8080). Empty = all-ports-public — the only safe setting until the provider runs the 0g-daytona fork images |
| `ATTESTOR_SUPPORTED_FRAMEWORKS` | Legacy fallback for `ATTESTOR_FRAMEWORKS` (names only). `ATTESTOR_FRAMEWORKS` names the framework agents run on, `0g-harness[:image]` (see `.env.example`) — recorded on each new deployment row, served by `GET /config`. Unset/empty = `0g-harness` on `ATTESTOR_SANDBOX_SNAPSHOT`, the setting to use. In either, `dsh` and the retired `openclaw`, `hermes` and `prime-agent` are refused at startup |
| `ATTESTOR_SECRET_ENV_ENABLED` | Opt-in (`true`/`1`/`on`/`yes`). `GET /config` then advertises `secret_env_scheme`, and the SDK seals the inference key of start/reset/retry to the agentSeal key instead of signing it in clear. Enable only once every image in `ATTESTOR_SANDBOX_SNAPSHOT` / `ATTESTOR_FRAMEWORKS` reads `SEAL_SECRET_ENV`. Default off |
| `ATTESTOR_PUBLIC_URL` | Attestor's public-facing URL. Injected into the sandbox container as `ATTESTOR_URL` (trailing `/` trimmed) so the container can POST `/provision` and `/status` back |
| `MOCK_SANDBOX` | Dev mock switch. When `true`, skips actually spinning up containers and only logs |

Upgrading from a release that named the harness framework `dsh`: rename the entry to `0g-harness` in `ATTESTOR_FRAMEWORKS` and point it at the 0g-harness image in the same roll. Startup renames every `dsh` deployment row to `0g-harness` and refuses a configuration that still names `dsh`, so the two cannot disagree.

LEGACY(framework-migration): an agent on a retired framework (openclaw, hermes, prime-agent) keeps running on its container until a create (reset, first start, retry), which runs it on 0g-harness and converts its data (`docs/framework-migration.md`); `/reset`, `/start` and a `/retry` that creates a fresh container record `0g-harness` on the row (`crates/shared/src/retired_frameworks.rs`). An operator's create of such an agent names 0g-harness's image.

Attestor and configured sealed images are released together. `/config.inference_capabilities` is derived from that release and the existing framework/snapshot configuration; there is no extra capability ENV. Administrative provider writes require the live owner of `ATTESTOR_APP_ID` in `ATTESTOR_TAPP_REGISTRY_ADDR`. See [rollout](../sdk/typescript/PROVIDERS.md).

### Storage (0g-storage)

| env | Meaning |
|---|---|
| `ATTESTOR_STORAGE_INDEXER` | 0g-storage indexer URL (target for encrypted dataKey uploads). Public (recorded on chain in each iData entry's `dataDescription` and printed in agents' boot logs), so it must not embed a credential; see `.env.example` |
| `ATTESTOR_STORAGE_FLOW_ADDR` | The contract on which files are registered (0G Storage v1's Flow). The attestor's wallet pays there, and it is a storage node that names it: a node that names another is refused. Unset, it is the one the code has for the chain id: testnet `0x22e03a6a89b950f1c82ec5e74f8eca321a105296`, mainnet `0x62d4144db0f0a6fbbaeb6296c785c71b3d57c526`; on any other chain every address is taken then. Set it when 0G Storage moves to a new contract. More than 0.1 0G for one file is never paid (a file of 32 MB costs 0.004) |
| `MOCK_STORAGE` | When `true`, uses keccak256 as a stand-in for the real merkle root and skips upload. When `false`, uses the real SDK (stable app signer needs gas on the configured 0G chain) |

### Database / process

| env | Meaning |
|---|---|
| `ATTESTOR_DB_URL` | Postgres connection string |
| `ATTESTOR_BIND` | HTTP listen address; defaults to `0.0.0.0:8080` |
| `ATTESTOR_JOB_RETENTION_SECONDS` | Retention for completed and failed jobs, cleaned periodically by the sweep. Default 3600 |
| `ATTESTOR_INDEXER_START_BLOCK` | Indexer's first-scan start block. Empty falls back to `latest-128` |
| `RUST_LOG` | Log filter |

### Owner notifications

| env | Meaning |
|---|---|
| `ATTESTOR_NOTIFY_RESEND_API_KEY` / `ATTESTOR_NOTIFY_FROM` | Email through Resend's HTTP API. Both set: an owner who registered an address (`POST /credentials/notify`) is emailed when an agent's count of credential requests rises, a week before a credential's `expires_at`, and about agents a release asks to move: once when the release is out and once in the last 7 days of each transition period (hourly sweep). A credential email names the agent and the count, never what the agent wrote. Either blank: no email |
| `ATTESTOR_NOTIFY_COOLDOWN_SECONDS` | Minimum seconds between two messages about the same agent. Default 600 |

### Releases

| env | Meaning |
|---|---|
| `ATTESTOR_RELEASES_FILE` | Path of the release file ([Announcing a release](#announcing-a-release)). Read again when it changes; a file that does not parse is logged and its last good content kept. Blank: no releases |

### Agent runtime URL composition

The container's public URL takes the form
`http://<port>-<sandbox_id>.<proxy_addr><path>`. The following four
entries decide path and port:

| env | Meaning |
|---|---|
| `ATTESTOR_SANDBOX_PROXY_ADDR` | Sandbox proxy's public domain (nip.io style, e.g. `sandbox.example:4000`) |
| `ATTESTOR_AGENT_SERVE_PORT` + `ATTESTOR_AGENT_SERVE_PATH` | Agent's public service entry, written on chain via tokenURI as the AgentCard `url`. **In 8004, "A2A" refers to the AgentCard itself, not this path**, so don't call this "A2A" |
| `ATTESTOR_AGENT_DASHBOARD_PORT` + `ATTESTOR_AGENT_DASHBOARD_PATH` | Owner-only operator dashboard entry, used by the deploy console |

### AgentCard assets (Ali OSS)

| env | Meaning |
|---|---|
| `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET` | OSS credentials. Deploy fails if either is blank |
| `OSS_BUCKET` / `OSS_REGION` | Bucket and region |
| `OSS_KEY_PREFIX` (optional) | Defaults to `0x<AGENTIC_ID_ADDR>`, namespacing by contract address |

## Tests

```bash
cargo test --workspace              # full suite
cargo test -p attestor-shared       # single crate
```

All tests live in inline `#[cfg(test)]` modules (there are no separate
`tests/` directories, so `--test '*'` matches nothing). They use the
InMemory implementations in `mocks.rs` to bypass Postgres, chain, and
sandbox dependencies. A single test starts in ~6s.

For the full regression procedure (local stack, live testnet, and the
failure-triage table), see [TESTING.md](TESTING.md) —
`scripts/e2e.sh` deploys, `scripts/verify-agent.sh` verifies.

Live checks discover container URLs from the deployment/SDK and authenticate
startup-log reads as the owner. CLI smoke uses a temporary config directory.
Clone/transfer checks retain generated wallet keys in a temporary directory
(or beneath `TEST_ARTIFACT_DIR`) with mode `0600`, so test assets remain
recoverable after a failure; stop their containers after the run.

Stable application identities and the production contract/TLS migration are documented in [APP_IDENTITY.md](APP_IDENTITY.md).
