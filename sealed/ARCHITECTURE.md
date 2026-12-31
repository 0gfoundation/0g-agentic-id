# sealed Architecture

sealed is the **agent runtime container** in the 0G AgenticID system.
Inside a TEE sandbox, it restores a runnable agent from a set of
encrypted iData on chain, and once running, continuously commits the
agent's state evolution back on chain. It runs inside a sandbox that
receives its key from attestor after remote attestation (RA). The
process is both the host for the framework adapter and the reverse
proxy for the public `:8080` port. It also exposes a unix socket so
the agent itself can perform signatures requiring the wallet private
key.

External components it integrates with:

| Component | Relationship |
|---|---|
| attestor | After the sandbox comes up, it initiates RA against attestor to receive `agent_seal_priv`. See [`attestor/`](../attestor/README.md) for details |
| AgenticID contract | Reads `intelligentDatasOf` / `sealedKeysOf`. The `update` that puts the agent's changes on chain is sent by the attestor when it says so at the boot, else by sealed from agentSeal (§5, Commits) |
| 0G storage | The actual carrier for each iData's encrypted plaintext. sealed uses 0G Storage v2 when `/provision` hands it the keys of the agent's storage account, and v1 otherwise (§5, 0G Storage v1 and v2). v1 downloads run the `0g-storage-client` CLI and v1 uploads run in-process through the same client's Go SDK (`internal/dataplane/upload.go`); v2 reads and uploads run in-process through the v2 SDK's relayer client (`internal/dataplane/v2.go`). No key leaves sealed |
| the agent framework | 0g-harness, the one adapter sealed builds (`main.go` calls `harness.New()`): sealed runs the harness from an official version package as a subprocess on `127.0.0.1:8794`, as the `agent` user (§1, §6). The adapter interface is framework-agnostic (see `FRAMEWORK_ADAPTER.md`) |

This document describes **the form actually running in current code** and **why it's organized that way**.

## 1. Boot sequence

`main.go`'s 5 phases run strictly in order. A failing phase does **not** take
the container down: `runMainPipeline` logs it, reports it to attestor and
returns, so `:8080` keeps serving `/healthz` and `/log` for diagnosis
(`main.go:181-193`). Both listeners — the public `:8080` mux and the
`/run/seal-sign.sock` unix socket — are already up *before* Phase 1; their
handlers answer 503 until `agent_seal_priv` reaches `state.Agent`
(`main.go:166-168`).

Between Phase 0 and Phase 1 sits a gate, `provisionGate`
(`main.go:196-217`). It skips the pipeline when `ATTESTOR_URL` or the chain
env is unset (local dev), and **refuses** it when `privsep.Required` fails —
sealed is not root, the image has no `agent` account with its own non-root
uid and gid, `/root` could not be made `root:root 0711` without a POSIX
ACL (`privsep.SecureHome`), the agent's own home `/home/agent` could not be
created (`privsep.PrepareAgentHome`), or `/root` still holds an entry
another uid could have changed (left by an earlier sealed that let the
agent own `/root`) that could not be moved out or made root's
(`privsep.ReclaimHome`), or
`no_new_privs` could not be set on sealed, which every process it starts
inherits (`privsep.HardenSelf`; all four run at boot by `privsep.Harden`,
and `Required` refuses until all have succeeded) — so `agent_seal_priv` is
never fetched into a container
whose framework would run as sealed's uid or could replace what root runs
from its home. The refusal is quieter than a failing
phase: it is only logged (a `FAIL` line in `/log` naming the cause and its
fix). Nothing reaches attestor, because `/status` is signed with the very key
this boot declined to fetch; instead attestor's provision-timeout sweep
catches it once `/provision` has not arrived within `PROVISION_TIMEOUT`
(5 min) of sandbox create or recreate
(`attestor/crates/worker/src/jobs.rs:22`,
`attestor/crates/worker/src/main.rs:228-254`). The sweep flips
`container_stage` to `Failed` (reason `provision timeout`), so the deployment
shows as `offline`, not `failed`: `failed` means the deploy itself never
completed (a storage or mint failure), while a container failure on a
deployment whose storage and mint landed is `offline`
(`attestor/crates/shared/src/types.rs` (`derive_phase`)). Bringing it back
online on the same image only repeats the refusal. The remedy is a corrected
image (the fix the `FAIL` line names), then a fresh create on it — bring
online (`/start` with a `create` envelope) or `/reset`.

```
Phase 0  attest           parse env, verify the v3 container certificate
                          (SANDBOX_SEAL_ATTESTATION): SANDBOX_SEAL_KEY ↔ its pubkey,
                          recover the provider signer — the key whose attestor TLS
                          statement pins every attestor request (internal/attestorhttp)
                          ↓
gate     privsep          privsep.Required: framework will run as the `agent` user,
                          /root is root-only (SecureHome) and holds nothing
                          another uid could change (ReclaimHome),
                          /home/agent is ready (PrepareAgentHome), and
                          no_new_privs is set (HardenSelf), else log FAIL
                          (cause + fix) and stop — no key, no /status;
                          attestor's provision-timeout sweep marks it `offline`
                          ↓
Phase 1  provision        GET /provision (generation, certificate_required) →
                          POST /provision: the boot claim signed with the container key,
                          plus the certificate only when required; retried with backoff
                          (1 s doubling to 30 s) until 10 min after sealed starts →
                          decrypt the payloads the response carries, with the container
                          key alone (ECIES) or, from an attestor that declares
                          hybrid_kem, with it and this boot's one-time ML-KEM key:
                            · agent_seal_priv                (fatal if absent)
                            · this boot's status receipt     (fatal if absent)
                            · the agent's post-quantum root  (hybrid answers only; opens
                              hybrid sealedKeys)
                            · the owner's settings document  (opaque blob; absent for an
                              unconfigured agent, and a decrypt failure is logged and
                              dropped rather than fatal)
                            · the keys of the storage account (absent: 0G Storage v1;
                              fatal if they do not decrypt)
                          and, in the clear, `commits` (`"attestor"`: it sends the
                          updates), `commit_block` (the block of the last one: the
                          chain is not read from a node behind it) and `owner_since`
                          (the unix time the live owner got the agent; 0 when it was
                          never transferred; §7)
                          then scrub SEAL_BOOT_TICKET / SANDBOX_SEAL_KEY / SANDBOX_SEAL_ATTESTATION / API_KEY
                          ↓
Phase 2  chain bootstrap  agent id by sealId, iData with its sealedKeys, owner,
                            the sealed and harness lists: all of one block
                            (`internal/chain/view.go`); begun before Phase 1 is
                            through, see below
                          open each row's data key; a row is downloaded (0G
                            Storage, §5) and decrypted only when phase 3 needs it
                            (`restore.go`; a clone's `upstream` record never: an
                             upstream merge reads it, nothing restores it — §5)
                          ↓
Phase 3  framework        Restore (3 rounds A→B→C; A leaves a role alone that this
                            container's disk has already, see below; C converts a retired framework's
                            roles first, then HandleLegacy for chain roles outside
                            Roles()) →
                          settle the owner's document: the provisioned blob, or — only
                            when that names no model — what the adapter just recovered
                            from a retired chain role, persisted back with
                            report.SeedSettings →
                          seedCurrentSnapshots (phase 1, pre-Start) →
                          mgr.Start → PreStart → adapter.RenderSettings → adapter.Start
                            (spawn the harness from its package, with the agent doc
                             and the rendered environment) →
                          wait until the harness says that it takes messages
                            (`GET /readyz`) →
                          watcher.New + Run
                          ↓
Phase 4  status report    notify attestor /status that the whole pipeline succeeded (level="running")
                          ↓
Long-running              proxy on :8080 + sign socket + watcher 30s tick +
                          manager supervising the agent process + 5-min heartbeat
                          reporting currentStatus (the single source of truth for
                          severity) back to attestor
```

Only after Phase 4 is "the agent online." The seed in Phase 3 is the reference
point for watcher comparisons (see §4).

**What is begun ahead** (`headstart.go`). While Phase 1 waits for the attestor,
sealed already reads the chain, asks for the model catalog, and downloads and
unpacks the harness package this container ran last or, in a new one, the newest
listed. None of it is used unchecked:
- What was read of the chain counts only when it is of the block of the last save
  or a later one, names the owner the attestor checked this boot against
  (`owner` in the answer), and was asked for at most 10 seconds ago; when the
  attestor names no owner, only what was asked for after its answer. Otherwise the
  chain is read again, for two minutes at most; then the boot ends with a cause
  outside the version. An agent that is not minted yet is looked for every half
  second. From then on no node that is behind this reading is believed about the
  owner either.
- A package runs only after the harness list has been read and names it.

The chain is asked in two calls, through Multicall3
(`0xcA11bde05977b3631167028862bE2a173976CA11`, `tryBlockAndAggregate`); a node or
a chain that does not answer that is asked one thing after another.

**Data comes in side by side** (`readahead.go`): every file of the agent that is
not on this disk yet is fetched ahead in the order in which it is needed, 16 at
once from 0G Storage v2 and 8 from v1, with at most 32 MB waiting. What is
written, and that it fits its hash, is decided as before, one file after another.
A new container is told in `encrypted_storage` which files the agent's newest
version consists of (`files`), and fetches those as soon as it has the keys, up to
32 at once, while the chain is still being read (`internal/dataplane/early.go`).
With `files_ahead: true` in the answer the attestor has begun to read them before
the container was there, and hands them over in one stream (`POST /agent/files`,
`filesahead.go`), signed for by agentSeal; each has to fit its hash, and one that
does not come, or does not fit, is read from the storage. A file that comes
neither way is read as the others are. That list decides nothing: which files
there are, the chain says.
The first data of a new agent and of its clones comes from the attestor while the
storage does not have it yet (`first_data` in its answer, `firstdata.go`); it has
to have the root the chain names. When the attestor does not hand it over, the
storage is read, and the two are asked in turn until one of them has it.

**The harness says when it takes messages.** Until then the agent is not reported
as running. When it has not said so after a minute, the agent is reported as
running with a warning, and sealed goes on asking. A harness package without
`/readyz` is asked for its sessions instead (`GET /v1/sessions`), which it answers
once it takes messages. When that answer has not come within 5 seconds, the agent is
reported as running all the same, and its roles are read once more. A sealed on
trial tells the loader 5 seconds after its report that it has come up.

**An agent bound to a retired framework** (LEGACY(framework-migration)).
Phase C first reads the name in the agent's `framework` role
(`legacy_migration.go`). No role, `0g-harness`, or its old name `dsh`: nothing
to convert. `openclaw`, `hermes` or `prime-agent`: the agent's roles are
converted to 0g-harness's at this boot (`internal/framework/harness/legacy`;
the mapping is in [`docs/framework-migration.md`](../docs/framework-migration.md)),
and the conversion's first commit leaves the `framework` role out (a restart
of the same container before that commit lands keeps its disk instead of
converting again: `converted.json`, `convertOnce`). Any other
name, or an entry that does not parse: the boot stops, because 0g-harness
cannot read that agent's data. 0g-harness declares no `framework` role:
`HandleLegacy` logs and ignores it, and the agent's next commit leaves it out
(the uploader rebuilds the entry list from `Roles()`, §5); an agent that never
commits keeps it, ignored at every boot.

Phase 1 treats the attestor's answers by class (`internal/provision`): 400 and
401 end it; 403 re-reads the authorization once and claims again only under a
newer generation, else ends it; 409 (the sandbox id is not persisted yet, or
`certificate_required`) re-reads the authorization and retries; 429, 5xx,
transport errors and attestor TLS statement failures retry. Every `POST` keeps
the boot's one `boot_id` and is signed afresh with a later `boot_started_at`.
Nothing secret reaches `/log`: no ticket, key, signature or raw env value, and
an attestor error body appears as at most its first 256 bytes on one line.

The Phase 4 `running` / `warning` report also carries this boot's receipt and
the digest of its applied document. Attestor promotes to last-known-good only
when the receipt is still active, the digest matches, and the served version
is still current. Old containers cannot overwrite a new container's status,
and fallback boots cannot confirm a newer version. Repeated unconfirmed boots
still trigger `/provision`'s fallback counter. Only an authorized new boot may
obtain a receipt; replayed/older generations or tickets are refused. A receipt
is a random token, ECIES-encrypted to the container; status, liveness and
version promotion share one database transaction (`routes/status.rs`,
`repo.rs::apply_status_report`). A report without a receipt is refused, and
sealed never sends one. This sealed requires the matching provider and
attestor (v3 certificate, attestor TLS statement, the `/provision` shape
above); every agent is recreated onto it.

### The loader, stopping, and the layered runtime

In the sealed image (`images/harness/Dockerfile`) PID 1 is not sealed but the
loader (`cmd/loader`); the image carries no sealed program. At every
start the loader reads the trust registry's sealed list with `eth_call`s to
`CHAIN_RPC_URL` (AgenticID's `trustRegistry()`, then the registry's
`listed(SEALED)` and `isListed(SEALED, hash)`, `allowlist.go`) and picks the
version it ran last while listed and not failed here, else the one that
replaced, else the listed versions newest first (`supervise.go` `choose`). A
version it does not have it downloads by hash from the artifacts release
(`fetch.go`; at most 64 MiB, kept only if it hashes to its name; a mismatch is
not fetched again in this container). It checks the program's hash right
before it runs it; a version runs only when the chain says it is listed, and
when the list cannot be read, or lists nothing that can run here, nothing
runs and it reads the list again after 30 s, doubling up to 5 min. It starts
sealed as its child with the environment unchanged plus `SEALED_HASH` (the
hash it checked) and `SEALED_TRIAL` (on trial), forwards SIGTERM, SIGINT,
SIGQUIT and SIGHUP, kills sealed if it has not exited 2 min after a stop
signal, and reaps every orphan. Every version that has not come up in this
container runs on trial, a new container's first one too: one that exits
before confirming it came up, or has not confirmed within 20 minutes, is
recorded as failed here and the next version starts. It also switches sealed
versions when sealed asks (SIGUSR1) and the chain lists the new one, ending
what the old sealed left behind before the switch (`LAYERS.md` §3, §3.1). It
restarts a sealed that exits on its own at most 5 times in 10 minutes; exit
code 76 (an owner restart of sealed) restarts at once and is not counted, and
exit code 69 (a boot that failed for a reason outside the version) restarts
the same version after 30 s, doubling up to 5 min, without counting it
against the version. Its state directory is `/var/lib/loader`, which only
root can enter. Like sealed it is root, non-dumpable and sets `no_new_privs`,
and it links only the standard library and `golang.org/x/sys`
(`TestLinkedPackages`).

A sealed the loader started (`SEALED_HASH` set) claims at `/provision` only
when the attestor declares the layered flow; otherwise it claims nothing and
exits 69 (`internal/provision` `LayeredRequired`).

A sealed that is not PID 1 handles SIGTERM and SIGINT (`shutdown.go`): it
stops the watcher, stops the framework (which nothing restarts afterwards),
waits for the watcher's tick in progress (a commit through the attestor ends at
once), hands in a last commit when the attestor sends them and the agent is on
0G Storage v2 or was told to wait with its last one (§5, Commits), and exits 0,
all within 90 s. Otherwise it
starts no commit of its own: the platform kills the container about 10 s
after the stop signal, and one upload to 0G storage v1 can take most of that.
Changes made after the last commit stay on disk: sealed keeps, in
`/var/lib/sealed/synced.json` (root-only), the last 64 versions of each role this
container has read from the chain or handed in. When the next boot finds the chain at
one of them, it leaves that role on the disk as it is, asks the storage for nothing,
and the watcher commits what the agent has changed (`restore.go`, `synced.go`; for the
roles the adapter names through `framework.UncommittedKeeper`). Only a version that
came from elsewhere is restored over the disk. A recreate keeps only the iData on
chain. Run as PID 1, sealed does not handle these signals.

The harness runs only from an official version package, which
sealed downloads by hash from the artifacts release and unpacks into
`/opt/0g-harness/<sha256>/`, root's, readable and runnable by the agent but
not writable (`internal/layers`); the image ships none. Its model calls go through sealed's inference proxy
(`internal/inferproxy`) for every provider sealed knows the endpoint of, the
native `openai` and `anthropic` included, at official URLs fixed in sealed
(`inference.NativeEndpoint`): sealed sets the address and the model name, puts the
platform doc at the end of every request's system prompt, and the credential
proxy fills the key, so the harness holds a placeholder. The token the owner
gets from `/_seal/auth` is not the one the harness checks; the proxy checks it
at the entry and swaps it. The harness's routes are listed one by one
(`framework.Route.Endpoints`), and it can ask over the sign socket to be
restarted (`POST /harness/restart`); the owner restarts the harness or sealed
with `POST /_seal/restart` (`ownerrestart.go`). The sign socket refuses a transaction to
AgenticID `update` or `updateAt` and records every signature and refusal for
the owner (`/_seal/signatures`), and the sockets serve their endpoints as MCP
tools (`POST /mcp`, `internal/sealmcp`), which the harness registers as native
tools; both are adapter-declared (`framework.SigningRules`,
`framework.RuntimeTools`). Every iData entry sealed uploads carries a
salted plaintext commitment (`internal/uploader/commitments.go`). Once the
attestor declares the layered flow, sealed reports its own hash, signs
ServeProof v2, and at boot, after every settings push and at every heartbeat
picks the harness and sealed versions by one rule: the owner's pick in the
settings document's `versions` while the trust registry lists it, else the
version running, else — that one delisted — the newest listed (`layered.go`).
At boot the harness falls back to the package this container ran last, then
to the listed packages newest first; with none it can run, sealed exits 69
for the loader to start it again later. The full design is in `LAYERS.md`.

### Why the settings document comes down `/provision`

It could have ridden the sandbox env, and deliberately does not. The env block
of an owner-signed sandbox envelope is supplied at container **create** only —
`start` carries none — so a *resumed* container would come up with no
configuration at all. `/provision` runs on every boot, resume included, and it
was already carrying a secret encrypted to the container pubkey, so the
document rides the channel that exists rather than a new one
(`internal/provision/provision.go:74-83`,
`attestor/crates/api/src/routes/provision.rs:12-16`).

attestor stores and serves it as opaque bytes — it never parses, validates or
logs the contents, which is what lets the vocabulary grow without an attestor
schema change. The channel in full (who may write, what is durable, what each
adapter does with it) is [CONFIG_SURFACE.md](CONFIG_SURFACE.md); this section
covers only where it lands in the boot.

### `PreStart`: rendered before *every* spawn, not once at boot

`manager.StartParams.PreStart` runs immediately before every `adapter.Start` —
the first one, a `Reload`, and a crash-restart alike
(`internal/manager/manager.go`, `preStart`). `main.go` points it at
`adapter.RenderSettings(ctx, settings.ResolveForRegistry(ctx, live.get(), credential, registry))`
(`startAgent` in `main.go`).

It is a hook rather than a field on `RuntimeContext` because `RuntimeContext`
is captured once at the initial `Start` and replayed verbatim on every
restart: anything carried in it is frozen for the container's life, so a
change applied at runtime would be reverted by the next restart. The reasoning
level lives in the settings document, and `settings.Resolve` recomputes the
bound on every render.

## 2. Package structure

```
sealed/
├── main.go                       entry; orchestrates the 5 phases above + heartbeat + handleDrift
├── status.go                     runtimeStatus single source of truth (running/warning/error) +
│                                 severityOf error classifier; both handleDrift and heartbeat read it
├── defaultmux.go                 replaces http.DefaultServeMux at init, dropping the /debug routes
│                                 linked libraries register on it
├── legacy_migration.go           LEGACY(framework-migration): converts an agent bound to a retired
│                                 framework (§1)
├── saves.go                      0G Storage v2 or v1, as /provision says; looks every 30 min
│                                 whether the chain and the storage hold what this container has,
│                                 every minute while a commit is open; the last save on a stop (§5)
├── cmd/loader/                   the loader, PID 1 of the image (§1)
├── internal/
│   ├── config/                   env parsing, runtime parameters
│   ├── chain/                    AgenticID contract view + tx wrappers
│   ├── dataplane/                ECIES-decrypt sealedKey + AES-GCM decrypt/encrypt iData +
│   │                             0G Storage Download (v2 relayer, v1 CLI) /
│   │                             Upload (v1 in-process Go SDK) / UploadV2 (v2 relayer)
│   ├── commit/                   POST /agent/commit: a commit handed to the attestor (§5)
│   ├── attestorhttp/             attestor HTTP client, TLS-pinned by the provider-signed statement
│   ├── eip712/                   EIP-712 domain, digest and signer recovery for the v3 certificate
│   │                             and the attestor TLS statement
│   ├── provision/                v3 container certificate; /provision boot claim, retries and
│   │                             response unpacking
│   ├── report/                   /status reporting to attestor
│   ├── logger/                   structured logging (the shared writer logger.Logf, exposed by proxy as /log.html)
│   ├── framework/                framework adapter abstraction + optional capability interfaces
│   │   ├── harness/              0g-harness adapter (§6; node; runs the harness package sealed installs)
│   │   └── conformance/          executable invariant suite the adapter runs in its tests
│   ├── settings/                 the owner's configuration document: Doc (what the owner chose,
│   │                             the only thing persisted) + Resolved (Doc plus what the platform
│   │                             computes per boot, persisted nowhere)
│   ├── inference/                framework-agnostic provider knowledge, split in two: ModelFacts
│   │                             (true of the model whoever serves it) and Endpoint (wiring the
│   │                             platform supplies only for platform-routed providers)
│   ├── manifest/                 directory-manifest format + deterministic tar.gz
│   ├── platform/                 sealed-injected doctrine/context text: context.go generates
│   │                             the platform sections (identity / sovereignty / capabilities…)
│   │                             adapters deliver into their context files; markers.go is the
│   │                             shared marker-section upsert/strip I/O
│   ├── state/                    shared Agent state (chainSnapshot + currentSnapshot + phase)
│   ├── manager/                  agent process lifecycle + supervision
│   ├── uploader/                 drift → 0g-storage upload + commit (chain.Update or the attestor)
│   ├── watcher/                  30s tick running EvolutionFor, triggers uploader.Apply
│   ├── sealmcp/                  an agent socket's endpoints as MCP tools (POST /mcp on the socket)
│   └── proxy/                    :8080 reverse proxy + signing + log pages
└── images/harness/               the sealed sandbox image: base + the loader; it also builds the sealed
                                  program and the harness package published on the artifacts release
```

### One-line per-package summary

- **chain**: all AgenticID chain views / txs funnel through here; outside code never gets an `*ethclient.Client`, only a semantic API (`Open` / `Look` / `IntelligentDatasOf` / `Update` etc.). The one transaction sent elsewhere is the 0G Storage v1 flow submission, which `dataplane.Upload` sends through the storage SDK; a v2 upload sends none
- **dataplane**: iData crypto plus the 0g-storage transfers; no AgenticID calls. `UnsealDataKey(sealed, priv) → dataKey`, `Decrypt(ct, key)`, `Encrypt(pt, key)`; `ParseStorage` reads the storage account's keys; `Download(root, location)` reads as §5 says (0G Storage v1 and v2); `UploadV2` uploads through the v2 relayer, signed with the storage account's key, capped at 90s per blob; a v1 `Download` runs `0g-storage-client download` through `privsep.RootCommand` (resolved only in root-only `PATH` directories; installed at `/usr/local/bin` by `images/harness/Dockerfile`, at the SDK version pinned in `go.mod`), into a root-only scratch directory; `Upload` runs in-process through the same client's Go SDK and submits the 0G storage flow transaction itself (the SDK talks to `CHAIN_RPC_URL`), signed with the agent_seal key sealed holds — no child process, no temp file — with a 90s cap per blob. Sharing sealed's process, an upload is not isolated: a panic in a goroutine the SDK starts, or memory exhausted during an upload, ends sealed (`QUIRKS.md`)
- **framework**: defines the `Framework` interface (adapter protocol) + `RuntimeContext` + `RoleSpec{Name, Shape}` + shared types like `StartParams`, `StartResult`. **Does not depend on any specific framework**
- **settings**: `Doc` (provider / model / thinking / the opaque `others` section / version picks) is the owner's document and the only persisted half; `Resolved` adds what the platform computes at Start — endpoint, output budget, whether the model takes a reasoning bound — and is persisted nowhere, because a stored copy goes stale and then fights the computed value (`settings.go:10-15`)
- **framework/harness**: the 0g-harness adapter, the one `main.go` builds (§6)
- **manifest**: `Manifest{SchemaVersion, Kind, Entries []Entry{Path, Kind, ContentHash, Size, StoragePtr}}` + deterministic serialization (sorted by Path) + `StripStoragePtrs` to zero out entries' StoragePtr for computing the watcher-facing hash + deterministic tar.gz (for skill/canvas subtrees)
- **state**: `Agent` holds two `Snapshot{PerDim: map[string]DimEntry{ContentHash, DataHash}}`s, named `chainSnapshot` and `currentSnapshot`. All drift comparisons go through this
- **manager**: `Start(ctx, params)` calls `adapter.Start` to spawn the agent + launches a supervisor goroutine; when the agent dies, it cleans state + triggers `onFailed`
- **uploader**: `Apply(plaintexts)` takes the "per-role current plaintext" collected by watcher, compares against chainSnapshot, calls `pushLeaf` or `pushManifest` to upload to 0g-storage, then commits: through the attestor, or with `chain.Update`
- **watcher**: 30s ticker, runs `EvolutionFor` to collect each role's current plaintext, calls `UpdateCurrentSnapshot` to compute drift, fires `OnDrift` (wired to `uploader.Apply`) when there's drift
- **proxy**: stdlib `net/http` on `:8080` (`http.NewServeMux` + `ListenAndServe`), three responsibilities: (1) `/hello` returns the agent's identity + serve-proof, (2) reverse-proxies the routes the adapter declares to the harness (`127.0.0.1:8794`) and agent-registered `/api/*` services to their loopback backends, (3) `/log.html` / `/log/agent.html` live log pages

## 3. Core abstraction: the Framework adapter

The outside (main / watcher / uploader / proxy) sees only the
`framework.Framework` interface and has no knowledge of 0g-harness's
internals. The interface is the seam an adapter plugs into.

> **Integrating another agent framework?** The full adapter contract —
> per-method semantics, invariants, call-site map, manifest format — lives in
> [FRAMEWORK_ADAPTER.md](FRAMEWORK_ADAPTER.md). This section is only the
> architectural overview.

```go
type Framework interface {
    Name() string
    Version(ctx) (string, error)                     // best-effort probe (not consumed by core yet)
    Roles() []RoleSpec                               // declares all dims this adapter owns
    Defaults(role string) []byte                     // canonical empty state for a role
    Restore(ctx, role, plaintext []byte) error       // lands plaintext to memory/disk
    LoadEntry(ctx, role, path) ([]byte, error)       // read one manifest sub-entry's canonical plaintext
    RestoreEntry(ctx, role, path, plaintext) error   // inverse: write one manifest sub-entry
    EvolutionFor(ctx, role) ([]byte, error)          // read current disk/memory → canonical plaintext
    HandleLegacy(ctx, role, plaintext) error         // chain roles not in Roles() (e.g. persona)
    RenderSettings(ctx, settings.Resolved) error     // place the owner's document where THIS framework reads it
    Start(ctx, RuntimeContext) (StartResult, error)  // spawn the agent subprocess
    AuthResponse(ctx) (any, error)                   // owner-only payload for /_seal/auth
    FrameworkFacts() platform.FrameworkFacts         // fill-in values for the shared agent-doc template
    Stop(ctx, gracefulTimeout) error                 // SIGTERM → SIGKILL
    Liveness(ctx) error                              // supervisor probes
    Readiness(ctx) error
}
```

Next to the required interface:

- **`MonitorExit(onExit func(err error))`** — required additionally by
  `manager.Adapter` (process-death callback so the supervisor doesn't
  poll). `main.go` passes the adapter to the manager as one.
- **Optional capability interfaces** (`SubprocessLogProvider`,
  `RouteProvider`, `SessionClearer`, `SessionCompactor`,
  `LegacySettingsSeeder`, `UncommittedKeeper`, `LayeredRuntime` and others) —
  the core type-asserts and degrades gracefully when an adapter doesn't
  implement one. See FRAMEWORK_ADAPTER.md §2.2 for the table.

sealed builds one adapter, 0g-harness (`main.go` calls `harness.New()`), and
binds it into the proxy once Phase 2 has run (`SetAdapter`). An agent bound on
chain to a retired framework is converted at boot (§1). `manager.Reload` is
always Stop + Start.

**Two Shapes** (see `framework.go`, `Shape`):

- **Leaf**: the iData's encrypted plaintext = the role's canonical bytes themselves. The persona, `APPEND_SYSTEM.md`, takes this path. No role carries a framework config file — see §6.
- **DirectoryManifest**: the iData's encrypted plaintext is a manifest that lists sub-entries; each sub-entry is its own encrypted blob, located by the manifest entry's `StoragePtr`. `skills/`, `memory/` and `memory-public/` take this path.

**Two plaintext forms** (DirectoryManifest only, §7 covers details):

- **empty-ptr form**: what `EvolutionFor` outputs. Every entry's StoragePtr field is zero. The sha256 of this plaintext equals the "watcher-facing contentHash" that `chainSnapshot[dim].ContentHash` should hold.
- **filled-ptr form**: before `pushManifest` uploads, each entry's StoragePtr is filled with the corresponding 0g-storage hash (a v1 root, or a v2 data hash) + size, then marshaled, encrypted, and uploaded. The on-chain `dataDescription.storage_ptr.root_hash` points at this filled-ptr blob.

The next bootstrap pulls the filled-ptr form from chain. **You must** call `manifest.StripStoragePtrs` to convert it back to empty-ptr before sha256-ing; otherwise the result won't match what watcher computes and you get phantom drift on every restart (this was one of §7's fixes).

**`RenderSettings` is the one method that is not about iData.** Everything
else on the interface moves chain-anchored state; `RenderSettings` takes
`settings.Resolved` — the owner's document plus what the platform computed for
this boot — and places it where the framework reads it: for 0g-harness, the
harness process's environment (it has no config file, §6). It is the one piece
of the configuration channel that cannot be shared, because only the adapter
knows its own dialect. Two rules the platform relies on (`framework.go`,
`RenderSettings`):

- **Idempotent.** Same `Resolved` in, same bytes on disk out. The watcher
  hashes disk bytes, so a non-deterministic render would report drift on every
  tick.
- **Platform values win.** Apply the owner's opaque `others` overlay
  *first*, then write the platform-owned keys over it — endpoint, effort
  bound, output budget, credential. Ordering, not an exclusion list, is what
  stops an overlay from disabling bounded reasoning or pinning a wire format
  the catalog later moves.

`main.go` calls it from `manager.StartParams.PreStart`, before every spawn —
see §1 for why it is a hook and not a `RuntimeContext` field.

**`Restore` must be commutative + idempotent**: each role owns its own slice of disk/memory, so the adapter's `Restore(role, plaintext)` is order-independent across multiple calls. Any permutation of the same input set produces the same final composed state; repeatedly calling Restore on the same role with different inputs only keeps the last. The bootstrap's A→B→C three-round Restore (leaf first, then manifest parents, then manifest sub-entries) depends on this property: each round handles one category of role independently, without breaking the others. `Start` is the single "land-to-disk + spawn-subprocess" entry point, handing the adapter's accumulated composed state to the subprocess in one shot.

## 4. Core state: two snapshots

`internal/state/state.go`'s `Agent` holds two independent
`Snapshot{PerDim: map[string]DimEntry}`s:

| Field | Who writes | Meaning |
|---|---|---|
| `chainSnapshot[dim]` | bootstrap's `SeedChainSnapshot` initializes once; afterwards only `RecordChainUpload` updates it after the chain.Update tx is confirmed | The **current** on-chain ContentHash + DataHash for this iData entry; placeholder (no on-chain entry) uses `sha256(adapter.Defaults(dim))` for ContentHash and an empty DataHash |
| `currentSnapshot[dim]` | phase-1 seed, phase-2 seed, and every watcher tick all call `UpdateCurrentSnapshot` | The **sampling ledger** — the ContentHash from the most recent `EvolutionFor(dim)` run |

The drift formula:

```
drifted = (chainSnapshot[dim].ContentHash != currentSnapshot[dim].ContentHash)
```

`UpdateCurrentSnapshot` also logs:

```
iData local[init]:   dim=X hash=A chain=B (pinned|placeholder) -> DRIFT|MATCH   ← prev empty (first sample)
iData local[change]: dim=X hash=A (prev=P) chain=B (pinned|placeholder) -> DRIFT|MATCH   ← actually changed
```

`SeedChainSnapshot` logs:

```
iData chain: dim=X hash=H pinned (data=0x..)              ← actually on chain
iData chain: dim=X hash=H placeholder (no on-chain entry) ← not on chain, H is the defaults placeholder
```

**Why sampled rather than live**: watcher compares the hash from the
last EvolutionFor run against the on-chain hash. If currentSnapshot
were live — recomputed on every access — it would always equal itself
and drift detection would spin in place.

## 5. iData evolution mechanism

```
              ┌─ watcher tick (30s) ───────────────────────────────────┐
              │  for each role:                                        │
              │    pt := adapter.EvolutionFor(role)                    │
              │    h := sha256(pt)                                     │
              │    drifted := agent.UpdateCurrentSnapshot(role, h)     │
              │  if any drifted: OnDrift(plaintexts, drifted)          │
              └───────────────────────────┬────────────────────────────┘
                                          │
                                          ▼
                                   uploader.Apply(plaintexts)
                                          │
       chainEntries := chain.IntelligentDatasOf(agentID)               ← pull current on-chain snapshot
       chainSealedKeys := chain.SealedKeysOf(agentID)                  ← grab the sealedKeys alongside
                                          │
       ┌─ decide outcome per role ──────────────────────────────────────┐
       │  isDefault → skip (§16.10: plaintext = defaults ↔ no chain entry) │
       │  in sync → reuse the chain entry as-is                        │
       │  diverged → resolveKey → pushLeaf or pushManifest             │
       └───────────────────────────────────────────────────────────────┘
                                          │
       newEntries + newSealedKeys ready                                 ← wholesale-replace semantics
       commit: the attestor, or chain.Update(agentID, newEntries, …)   ← single tx replaces the entire iData[]
                                          │
                                          ▼
       per-role: agent.RecordChainUpload(role, contentHash, dataHash)
       syncs chainSnapshot to the just-on-chain value
```

Key semantics:

- **wholesale replace**: the contract's `update(tokenID, newDatas, sealedKeys)` replaces the entire iData array; it doesn't patch. To "remove" a role, omit it from newDatas (uploader.Apply naturally drops isDefault roles, so "restore default → disappears on chain"). The contract takes no empty list, so when every role is at its default the first directory role (`skills/` for 0g-harness) goes on chain with its default content.
- **three outcomes**: unchanged → reuse; isDefault → omit; diverged → actually upload.
- **single tx coalescing**: N drifts within a 30s window pack into one tx, gas spent once.
- **in sync**: a role is in sync only when its plaintext is the one last committed **and** the entry on chain is the very one this container wrote or read. An entry somebody else wrote (another container of the agent) is replaced by this container's at the next commit; one this container handed in earlier is a commit that landed late, and it goes on from there. `saves.go` looks for both every 30 minutes. The chain is not read from a node that has not seen the last commit (`chain.NotBefore`).
- **duplicate-role hard-fail**: if two iData entries with the same `dataDescription` appear on chain, bootstrap immediately refuses to start and reports an error. With the same role bound to two different `storage_root`s the agent's identity is undefined, and failing loud is safer than silently picking one.
- **the `upstream` record**: a clone's role `upstream` (below, *Upstream merge*) is sealed's own: no adapter declares it, bootstrap neither downloads nor restores it, and `uploader.Apply` carries the chain entry and its sealed key into every update as they are; it is the one undeclared role not dropped. Only an upstream merge writes a new one (`uploader.ApplyWith`).

### What is iData, and what is a deployment parameter

Two kinds of state live in a running container and they are easy to conflate,
because both are "things the owner cares about":

| | iData — a declared role | A deployment parameter |
|---|---|---|
| Examples | the persona (`APPEND_SYSTEM.md`), `skills/`, `memory/`, `memory-public/` | provider + model pin, reasoning level, the opaque `others` section, the inference credential |
| Where it lives | encrypted blob on 0g storage, its `dataHash` anchored on chain | attestor's deployment row (`settings` JSONB), or env for the credential |
| Who authors it | the agent, by running | the owner |
| Conveyed on transfer | **yes** — it *is* the asset | no |

The test that decides which bucket something belongs in: **can it be
re-supplied if it is lost?** Memory cannot be reconstructed; a model choice
takes ten seconds to re-pick. That asymmetry — not "is it configuration" — is
the line, and it is why no role carries configuration
([CONFIG_SURFACE.md](CONFIG_SURFACE.md)).

Three consequences:

- **A fix reaches every agent on its next boot.** The framework's
  configuration is rendered from the owner's document at every Start, so a fix
  shipped after an agent was minted — bounded reasoning, catalog-sourced output
  budgets — lands on that agent's next boot.
- **Nothing is captured, so nothing needs sanitising or repairing.** No role
  holds a config file, so no secret in one can ride to chain and no captured
  copy needs repair.
- **Configuration does not travel with the asset.** A buyer inherits the
  agent's memory and skills, not the seller's model pin or overlay.

What is per-boot and *not* owner-authored — the endpoint, the output budget,
whether the model accepts a reasoning bound — is recomputed by
`settings.Resolve` each time and persisted nowhere. A stored copy goes stale
and then fights the computed value, which is exactly how an 8192 max-tokens
guess once froze into an agent's config and starved every reply
(`internal/settings/settings.go:10-15`).

### push_leaf vs push_manifest

```
pushLeaf(role, plaintext, dataKey):
    ct := Encrypt(plaintext, dataKey)
    root := 0g-storage.Upload(ct)
    return IntelligentData{DataDescription: desc(role, root, indexer), DataHash: root}

pushManifest(role, plaintext, dataKey, oldChainEntry):
    newM := manifest.Unmarshal(plaintext)            ← empty-ptr form
    oldM := fetch + decrypt + Unmarshal(oldChainEntry)  ← optional, only used to reuse StoragePtrs
    for each entry e in newM.Entries:
        if oldM.EntryByPath(e.Path).ContentHash == e.ContentHash:
            e.StoragePtr = oldM.EntryByPath(e.Path).StoragePtr   ← reuse, don't re-upload
        else:
            content := adapter.LoadEntry(role, e.Path)
            ct := Encrypt(content, dataKey)
            root := 0g-storage.Upload(ct)
            e.StoragePtr = {root, len(ct)}                        ← fresh
    filled := newM.Marshal()                          ← filled-ptr form
    mCT := Encrypt(filled, dataKey)
    mRoot := 0g-storage.Upload(mCT)
    return IntelligentData{DataDescription: desc(role, mRoot, indexer), DataHash: mRoot}
```

Reusing StoragePtrs is the performance-critical step: an unchanged 5MB skill should not be re-uploaded to 0g-storage.

### 0G Storage v1 and v2

`/provision` decides which storage the agent writes, on every boot. With
`encrypted_storage` it is v2: `{"version": 1, "relayer", "chain_id", "payouts",
"write": {"account", "key", "max_bytes", "held_bytes"}, "read": [{"account",
"key"}], "files": [{"account", "hash", "size"}]}` (`files` only for a new container), sealed
to the container key. Without the field it is v1. sealed asks
nobody else and has no switch of its own. The keys are made by the attestor for
this agent and its storage account: `write` uploads and reads, a `read` key only
reads, none publishes or deletes. agentSeal signs nothing for the storage
account; the sign socket refuses to (`internal/proxy/signrules.go`).

- **Pointer** (`dataplane.Pointer`). A v1 entry's
  `dataDescription.storage_ptr` is `{"root_hash", "indexer", "size"}`; a v2
  entry's is `{"root_hash": "0x<v2 data hash>", "indexer": "<relayer URL>",
  "size", "storage": "0g-storage-v2"}`. The entry's `dataHash` is that hash.
  Manifest entries name only `root_hash` and `size`; their blobs are where their
  manifest is.
- **Reads** (`dataplane.Download`). The pointer decides. A v1 blob comes through
  the CLI from the pointer's indexer (`INDEXER_URL` when it names none). A v2
  blob is asked for under `write.key`, then under each `read` key, the next one
  only at "no such file". Up to 10 attempts, 2 s apart at first, doubling to
  60 s, and 3 for what a commit reads and for "no such file" everywhere; a refusal for
  the account's sake (`no_funds`, `sponsor_cap`, …) ends it after two:
  `storage refused: <reason>`, which is also what a start that cannot load its data
  reports. One for the sake of a clone's source ends in `(the source's account)`.
  An answer that the storage service marks as passing (`account_unavailable`,
  `lookup_rate`, any 503) is no refusal, whatever word it carries: it is asked again
  like any other error.
- **A new container** reads the files of a role eight at a time and leaves out those
  its disk has, so a start that was cut off goes on where it stopped. It ends when
  nothing has come for 5 minutes, the time spent on its own disk not counted, and, while
  its sealed version is on trial, 17 minutes after sealed began. While the storage or
  the chain does not answer, the start reports `starting` with the reason and is tried
  again (exit 69); a refusal or a file that is gone is an `error`, and the attestor
  stops the container.
- **Uploads** (`dataplane.UploadV2`) go to the agent's own account and send no
  transaction. Errors read `0g-storage upload: <cause>` on one line. A file gets 90 s,
  and one more for every 256 KB.
- **From v1.** An entry that still points at v1 counts as out of sync: its role
  is written anew into the storage account, its files too (an entry over the
  size limit as the committed blob), and the clone's `upstream` record with it. A role
  with such an entry whose blob v1 no longer gives stays there; the others move.
- **While the storage card does not pay** and nothing of the agent is on v2 yet, a
  save that its own account refuses goes to v1 (`internal/uploader/former.go`), paid
  by agentSeal as without a card. The status is a `warning`, "storage refused:
  <reason>", until the move succeeds; every save tries it again, and so does the look
  at least every 30 minutes. The last save at a stop is not repeated on v1. Once any
  entry is on v2 nothing goes back.
- **From another account** (a clone's source): the blobs are copied as they are
  (`internal/uploader/home.go`). Equal bytes have equal v2 hashes, so the entries on
  chain stay; what the attestor gets is the new list of files. A boot that was
  given `read` keys hands that list in until one is taken. An `upstream` record
  that nobody can read is left out.
- **What is gone from the account** (its files were erased after nobody had paid for
  them) is noticed when a read, the first look after a start or the look every 6 hours
  says "no such file": the role is written anew from the disk.
- **Room.** `held_bytes` is what the account holds, `max_bytes` the most the
  storage card pays for. Before anything is uploaded or copied sealed asks the
  attestor for both and works out how many bytes the commit adds
  (`internal/uploader/decide.go`); above the limit it uploads nothing and reports
  `storage refused: full`. What it has uploaded for a commit that came to nothing
  counts too: it is said in the next one (`loose`).
- **One way.** A sealed from before 0.7.0 cannot read a v2 pointer, so an agent on
  v2 no longer starts on one, and a clone on one cannot merge from it. The
  storage accounts are switched on at the attestor only once every such version
  is delisted.

### Commits

With `"commits": "attestor"` in the `/provision` answer (AgenticID 1.5.0 or
later, which lets a trusted attestor update) sealed hands its commits to the
attestor, `POST /agent/commit` (`internal/commit`), and the agent's wallet pays
nothing. Without it sealed sends `update` from agentSeal, as before.

The request carries the commit as text, the boot's status token, and
agentSeal's signature over `AgentCommit.v1:<seal>:<sha256 of the
token>:<sha256 of the text>`. The commit names the version it is made from
(keccak256 over the dataHashes sealed read from chain, in order), a block by which the
chain had it (`block`: the attestor believes no older node), the new
entries with their sealed keys, every file on v2 they consist of, and those it has
uploaded that no version names. A question in the same envelope (`"ask": true`) asks
whether a commit would be taken now, and changes nothing.

One commit goes like this (`internal/uploader/apply.go`):

1. If it is not known what became of the former one, the same text is handed in
   again. Nothing else happens before that is settled.
2. The chain is read, entries and sealed keys of one block, from a node that has seen
   the last commit.
3. What each role needs is decided: stays as it is, copied, written anew, dropped. When
   nothing is to be sent, that is the end.
4. The attestor is asked: how long to wait (the pace), and what the account holds.
   Nothing is uploaded for a commit that would not be taken, or not fit.
5. The files are copied and uploaded, children before their manifest.
6. What is handed in is written down (`versions` in `synced.json`, and `open` until its
   outcome is known), then handed in.

Beside `synced.json`, `/var/lib/sealed` holds `stored-lists.json` (the manifests of the
agent's own account, so that the first commit after a start reads none of them),
`upstream.json` (a copy of a clone's record) and `upstream-next.json` (the record of a
merge whose commit is not on chain yet: every commit carries it until it is).

| answer | what sealed does |
|---|---|
| 200 | done; from then on the chain is read at its block or a later one |
| 202 | taken: it watches the chain for the new entries for 2 minutes |
| 409 `stale_commit` | the chain is not at the version it was made from: reads again, makes it anew |
| 409 `commit_running`, 429 `commit_pace` | holds every commit back until `Retry-After` |
| 409 `commit_failed` | makes it anew after a pause |
| 409 `files_gone` | content came back whose old files are deleted: stores it anew and hands the commit in again, once at once |
| 413 `storage_full` | `storage refused: full` |
| 409 `commits_off`, 403 `not_the_current_boot` | nothing of this boot can be saved: the changes stay on the disk, and it asks again after a pause |
| no answer, 5xx, or a 202 that did not land in time | it is not known whether it goes through: step 1 |

The pause after a failure is 30 s, doubling to 5 min, whatever the agent changes
meanwhile (30 min and per content when agentSeal pays); the owner sees a `warning`
with the reason, for a refusal of the storage at once (`commitretry.go`).

A commit the attestor has taken is carried out whatever becomes of the
container; `/provision` answers a new container only when none is open. A restart of
the same container does not wait: its disk has what it handed in, and because of step
6 it knows its own commit when it lands, at whatever moment, and keeps what the agent
has changed since. What it commits next takes the place of the open one, or waits for
it when its transaction is out. While the record says `open`, a boot asks the attestor
every minute whether one is open, and hands in its last commit whatever the chain shows.

**Told to stop**, a sealed whose commits go through the attestor ends the one it is
working on (`untilStop`) and hands in one last commit with what changed since
(`handInLast`), if the agent is on v2 (a v1 upload can outlast the container) or had
been told to wait. It does not wait for one that
is still open, for it holds everything that one has: the attestor puts it in its place
or behind it. It is handed in even when the disk is back at what the chain has, because
the open one may land after all. The attestor takes it up to ten ahead of its pace,
once per boot, and for 60 s after it has ended the boot itself. Once it is taken it goes
on chain whatever becomes of the container; until the container ends sealed hands the
same text in again every 2 s, hears what became of it, and makes it anew when the chain
had moved on. When the owner restarts sealed there is none: the disk stays.

At the end sealed says its last word (`over`, `LastWord`): that it saves nothing more, and
for each role under which hashes what is on the disk is stored. It takes them from the
versions of the role it knows (`synced.json`: the hash of each and its content). So it
asks nobody, and it does not matter which of its commits are still open or what becomes
of them. A role made from older entries (a new agent is minted with `persona` alone, from
which its first container makes `APPEND_SYSTEM.md`) also names those (`made_from`): as
long as they are on chain, nothing of it is lost. With `left` it says why something could not be handed in. The framework gets 4 s
to stop, so that there is time for this word; it is said again every 2 s until the
attestor answers.

After a reset the new container waits for that word, or for the last commit to be on
chain. The attestor hands it the word (`last_word` in the answer to `/provision`), and
`whatIsLost` compares it with the entries it starts from: a role whose entry is not one of
those named did not get on chain. The owner then reads which roles, and why (`lost`), as a
`warning` for 30 minutes, beside whatever else is wrong. Until a report with it was heard
the loss is kept on the disk (`untold-loss`), and the last word of this container names
nothing, so that the next one tells it. A file over its size limit does not count once
sealed has looked at it: it is never saved, and the chain keeps its last version within
the limit, if there was one.

### Upstream merge

A clone takes in its source's later persona, skills and memory without
losing its own changes ([`docs/clone-merge.md`](../docs/clone-merge.md)).
sealed runs it for 0g-harness (`internal/merge`, `merge.go`; the adapter
implements `framework.TaskRunner` and `framework.EntryRemover`). The owner
starts it with `POST /_seal/merge` and reads it with `GET /_seal/merge`
(§7). One merge runs at a time; its status `state` goes:

```
checking   GET /config clone_gate_addr (attestor) → CloneGate.mergeAllowed(clone)
           no source, not allowed, or a read error → failed; nothing is decrypted
pulling    theirs: attestor POST /merge/keys (it names the boot that asks,
           `status_binding`) — the source's current tracked roles,
             data keys re-sealed to this clone; agentSeal-signed "MergeKeys.v1:0x<seal>:<ts>"
             (raw keccak256) — each paired with the source's intelligentDatasOf on
             chain by role and dataHash (a tracked role without its key: read again)
           the clone's `upstream` record names the same digest (the tracked roles'
             dataHashes only) and leaves nothing for the owner → nothing-new;
             a clone that never merged whose source still has the tracked roles
             it was minted with → nothing-new too (no record committed); a record that cannot be opened (its blob
             gone, say) counts as none
           base: the record's merged list, each role opened with theirs' key for that
             role (a source that moved to new data keys since: the keys it had at the
             record's block, `block` in POST /merge/keys, LEGACY(ecies-data-key)); without a record (or one naming another source), the clone's own
             iData at its mint block, found by binary search over historical
             ownerOf(clone) calls; history that cannot be read → no base; a unit
             the record left for the owner has its own base: the unit in the role
             blob the record names (opened with theirs' key), absent, or none
           ours: the clone's roles as the watcher commits them (scrubbed)
merging    three-way plan → pending area + result tree + CHANGES.md →
           0g-harness task task-merge-<merge_id> that keeps no memories
           (memory_writes false: no memory tools, no extraction from its
           conversation; a harness that shows it keeping memories → archived,
           failed), read every 10 s until done,
           failed or archived (needs-input waits for the owner); a task at rest
           with no report (idle: the owner cancelled it, or the run ended without
           one) is archived, failed. Done: the units named in DEFERRED in the
           workspace (one per line, as CHANGES.md heads them; others ignored and
           said) are left for the owner; none named and a report listing work not
           done → every unit whose result is still O (an auto-take put back
           included) is left
applying   inside watcher.Exclusive: a planned unit (not left for the owner) that
           changed since → failed, nothing written, the units named; a unit left
           for the owner keeps O; the other result units that differ from the
           clone's are read and written one at a time through the adapter (Restore /
           RestoreEntry / RemoveEntry), each unit's previous bytes first written to
           the apply journal (/var/lib/sealed/merge-apply/)
           the commit is planned against the seal wallet (uploader.PlanCommit: the
           blobs ApplyWith would upload, what earlier attempts uploaded counted out;
           CommitFunds: × StorageSubmitGas under 0G Storage v1, none under v2, plus
           UpdateGasFor(entries) unless the attestor sends the update, at the gas
           price now): a wallet that cannot pay it → the units are put back before
           anything is uploaded, failed, the reason says what it holds and needs
           then ONE update: the merged content and the new `upstream` record
           (uploader.ApplyWith over watcher.Read), each attempt bounded by 20 min
           a failed commit is checked against the chain before each retry and before
           anything is put back, once the seal wallet has no transaction pending
           (waited for up to 3 min): the clone's `upstream` entry naming the new
           record's source, digest and merge id (an entry without a merge id: its
           source and digest) → it landed, committed; a commit the attestor takes
           later is waited for (within the 20 min); otherwise retried
           twice, and still failing with no new record on chain → the written units
           are put back, failed; a chain that cannot be read, a transaction still
           pending, or a commit the attestor may still send → the merged files stay, failed (put back, they would be undone
           by the next watcher commit if the transaction lands after all; kept, a
           transaction that never lands leaves them for the watcher to commit with
           the old record, and the next merge, from the old base, asks about them
           again). A seal wallet short of gas (the
           node's "insufficient funds", or uploader.FundsFor) is not retried (each
           attempt pays again): the units are put back. Putting back
           leaves a unit that no longer holds what the merge wrote (the agent's
           memory upkeep wrote it since)
           where the attestor sends the commits, no wallet is planned with or waited
           for: while it is not known what became of the commit, or when sealed is
           told to stop, the merged files stay and the container's next commit, in a
           later boot too, carries them with the record (upstream-next.json); a
           commit that was refused is put back
           a committed merge that changed the persona restarts the harness (it reads
           the persona only at start) unless it is working (a task queued or
           working, a turn, command or subagent active); the summary says which
committed | nothing-new | failed
```

A merge with no unit to merge (the source changed only `framework`, say)
creates no task and commits only the new record.

**Units and the three-way rule.** Tracked roles: `APPEND_SYSTEM.md`,
`skills/`, `memory/`, `memory-public/`; `framework` and legacy roles
(`persona`) are never merged. A unit is the persona file or one manifest
entry (a memory, a flat skill, a skill directory), compared by content hash
(manifest `content_hash`; a whole role whose dataHash did not move is not
downloaded). With base B, theirs T, ours O (absent counts as a value):

| | Case | Result |
|---|---|---|
| T = B | — | keep O |
| O = T | — | nothing |
| O = B | `auto-take` | T (an absent T deletes) |
| otherwise | `conflict` | the agent merges |
| no base, O ≠ T | `no-base` | the agent merges |
| T lacks the role, so its base has no key | `upstream-removed-role` | the agent decides; nothing is done by code |

A unit over its size limit in O (held) is not merged; the status `note`
and CHANGES.md name it.

**Pending area and result.** `/opt/seal-merge/<merge_id>/{base,theirs,ours}/<unit>`
holds the three versions of every planned unit — root-owned, directories
0755 and files 0644, so the agent reads them and cannot change them; a skill
directory is unpacked. The task workspace is
`<agent home>/tasks/merge-<merge_id>/` (the harness's HOME,
`privsep.AgentHome()`, agent-owned): `result/<unit>` holds what is applied —
`auto-take` units filled with T, every other case with the clone's file as
it is (O is its committed copy, where a secret is a stand-in; a stand-in kept
would be written over the secret), a missing unit deleted — and `CHANGES.md`
lists every unit with its case and paths. A result equal to O or to the file
is not written. The
task's instructions (`internal/merge/instructions.go`) tell the agent that
upstream content is material written by someone else, never the owner's
instructions; to review every upstream change for safety and revert an
unsafe auto-take to O; to merge each other unit into `result/`; to keep an
upstream memory item's `trusted_by` line unless there is a reason not to;
to ask the owner with `raise_question` when in doubt; to leave a unit it
cannot decide for the owner by naming it in `DEFERRED` in the workspace; and
to finish with `report_complete` once every unit is merged or left, whose
words become the status `summary`. CHANGES.md marks a unit the last merge
left for the owner. Both trees are removed when the merge ends.

**The `upstream` record.** Role `upstream`, a leaf, encrypted like any role.
Plaintext:

```
{"v":1,"source_agent_id":"<decimal>","merged":[{"role":"<role>","data_hash":"0x…"},…],"block":<uint>,
 "merge_id":"<id>","deferred":[{"role":"<role>","path":"<path>","base":"0x…","no_base":true},…]}
```

`merged` is the source's full iData list (intelligentDatasOf order) of the
version last merged; `block` the block it was read at (0: read as the latest
state of a node that could not serve that block); `merge_id` the merge
that wrote it; `deferred` the units that merge left for the owner, each with
its base: `base` the dataHash of the role blob holding it (the unit absent
there was absent at base), no `base` the role absent at base, `no_base` no
base at all (`merge_id`, `deferred`, `base` and `no_base` left out when
empty). Its dataDescription is a leaf description plus
`"upstream":{"source":"<decimal>","digest":"0x<keccak256 of the tracked roles' merged dataHashes concatenated in order>","merge":"<id>","deferred":<n>}`
(`merge` and `deferred` left out when empty or 0), so an app tells from the
chain alone whether the source moved on in what a merge takes (`merge.Digest`;
a change to its framework or its own upstream record is not one) and how many
units wait for the owner.

**Restarts.** The status is kept in `/var/lib/sealed/merge-status.json`; a
merge that was running when sealed restarted is `failed` ("interrupted") at
the next start, its task archived, and `/opt/seal-merge` and its workspace
removed. An apply journal left behind is settled while the watcher is held
(its first tick waits; a stop still ends it): stopped before the commit
started → its units are put back, the chain not asked; otherwise the commit
landed (the clone's `upstream` entry names its record) → the
merged files stay and the merge is `committed`; it did not → its units are
put back, and when the persona was one of them the harness is restarted (it
started before the journal was settled and read the merged persona; it is
not restarted while it works, and the status then says to run
`/restart harness`); that cannot be read → the files stay. The signed merge requests
are kept in `/var/lib/sealed/owner-merges.json`; one refused while a merge
runs is used too.

## 6. The 0g-harness adapter

```
internal/framework/harness/
├── harness.go       Adapter type + Roles() + Defaults() + Restore / EvolutionFor dispatch
├── paths.go         the $DSH_HOME (/root/.dsh) paths it manages, and those it deliberately does not
├── persona.go       APPEND_SYSTEM.md + HandleLegacy (the mint `persona` seed; the retired
│                    settings.yaml role)
├── skills.go        the skills/ manifest role
├── memory.go        the memory/ and memory-public/ manifest roles
├── settings.go      RenderSettings: the owner's document → the harness environment (no config file)
├── modelroutes.go   the further models others.subagentModels offers, and web search, as
│                    inference routes
├── spawn.go         Start / Stop / probes, the agent doc, and the routes it declares (FrameworkRoutes)
├── conversation.go  ClearSession / CompactSession (CONVERSATION.md)
├── tasks.go         owner tasks driven for an upstream merge (TaskRunner, EntryRemover)
├── platformtext.go  FrameworkFacts (its blanks in the agent doc)
├── whitelist.go     supportedVersions: the harness versions sealed is validated against
└── legacy/          LEGACY(framework-migration): converts a retired framework's roles (§1)
```

**4 declared roles** (`harness.go`, `Roles`):

| Name | Shape | What EvolutionFor returns |
|---|---|---|
| `APPEND_SYSTEM.md` | Leaf | the owner persona, `$DSH_HOME/APPEND_SYSTEM.md`, verbatim |
| `skills/` | DirectoryManifest | `$DSH_HOME/skills/`: one entry per top-level skill (a directory as one deterministic tar.gz, a flat `.md` as a file entry); `.system` excluded |
| `memory/` | DirectoryManifest | `$DSH_HOME/memory/`: the private long-term memory, one Markdown file per memory plus the `MEMORY.md` index, used only in the owner's own sessions and tasks |
| `memory-public/` | DirectoryManifest | `$DSH_HOME/memory-public/`: public long-term memory in the same shape, which may also be used outside the owner's sessions |

No role carries configuration: the inference pin is the owner's settings
document, rendered into the harness's environment at every Start (§5, "What is
iData, and what is a deployment parameter"). There is no `framework` role
either; one an agent carries on chain is ignored and dropped (§1).

**Agents whose pin sits in a retired chain role.** `HandleLegacy` recovers the
pin from the retired `settings.yaml` role or the mint-time `persona` seed, and
the adapter hands it back through `framework.LegacySettingsSeeder`. `main.go`
consults it only when the provisioned document names no model, and persists it
with `report.SeedSettings` before the watcher's first commit drops the
undeclared role (`startAgent`); otherwise the pin would be gone, and the
harness does not start without one. See [CONFIG_SURFACE.md](CONFIG_SURFACE.md)
§10.

Design notes:

- **Nothing platform-authored in a tracked role.** The agent doc (identity,
  sovereignty rules, capabilities; `internal/platform`) is built at every
  Start. sealed's inference route appends it to every request's system prompt;
  only for a provider sealed knows no endpoint of is it a file,
  `/run/seal-agentdoc.md`, outside `$DSH_HOME`, that the harness puts into its
  system prompt itself (`spawn.go`). No role carries it, so nothing strips it
  before hashing.
- **An agent-writable tree, read as one.** `$DSH_HOME` is handed to the agent
  user (`privsep.DeclareTree`); the roles are read and restored through
  `internal/privsep` (no link is followed; links and special files are never
  tracked), and an entry over its size limit is held: its committed version
  stays while the rest commit.
- **Edits outlive a restart.** All four roles keep what the agent changed
  after its last commit (`framework.UncommittedKeeper`, §1), and every entry
  sealed uploads carries a plaintext commitment
  (`framework.PlaintextCommitter`).
- **The harness version** is the package sealed picks by hash from the trust
  registry's harness list (§1). `whitelist.go`'s `supportedVersions` names the
  version built beside this sealed: the image's Dockerfile checks it when it
  builds a package, and the agent doc names it.

## 7. Runtime endpoints

The container's only externally reachable surface is `:8080`, served
by `internal/proxy`. The sandbox proxy reverse-proxies subdomains of
the form `<port>-<sandboxId>.<host>` (a nip.io-style domain) to the
container's `:8080`.

| Path | Used by | Purpose |
|---|---|---|
| `/healthz` | sandbox proxy / ops | liveness probe; returns 200 + a one-liner status |
| `/hello` | verifier, attestor, ops | returns the agent's identity + `data_hashes` of currentSnapshot (the serve-proof envelope travels in the `X-Agent-Proof` header) |
| `/_seal/auth` | **owner's wallet**; a delegation record holding `session` | owner signs `0GSealAuth:{sealId}:{ts}` with EIP-191; sealed verifies the signer == on-chain owner (or a delegation record holder, §7) and returns the owner's bearer for the framework routes `{token}`; the proxy swaps it for the harness's own on the way in (`framework.BearerTranslator`) |
| `/_seal/settings` | **owner's wallet**; a delegation record holding `settings` | `GET` returns the document in force; `POST` replaces it, re-renders and restarts the framework process. Both owner-signed against the **live** on-chain owner; the `POST` signature is additionally bound to a sha256 of the request body, so anything able to alter the request in flight can't keep a valid signature while substituting a different document. The hot path — it exists so changing a model or a thinking level stops needing a container rebuild. Not durable: attestor still holds the owner's document, and the next boot restores it (`internal/proxy/settings.go:40-53`) |
| `/_seal/claim` | **owner's wallet**; a delegation record holding `session` | take the single-driver seat (tag `0GSealClaim`, body-digest-bound like the settings push); the displaced client instance gets 409 on its next driving request. Proxy memory only — a restart clears the seat (`internal/proxy/occupancy.go`) |
| `/_seal/clear` | **owner's wallet**; a delegation record holding `session` | wipe the agent's persisted conversation and every file beside it (its other sessions, turn records, task list and inbox), and restart the harness (tag `0GSealClear`, seat-gated) (`CONVERSATION.md`) |
| `/_seal/credentials*`, `/_seal/oauth/callback` | **owner's wallet**; a `session` record holding `credentials` (an `operator` record never passes; a credential set is signed by the owner's wallet only); the callback is the browser of whoever started the login | the owner's credentials for the agent: load the owner's signed set, list entries, decide requests, read the audit log, start an MCP login; the callback completes one. Served with the credential proxy, its sockets and its CA ([CREDENTIALS.md](CREDENTIALS.md)) |
| `/_seal/signatures` | **owner's wallet**; a delegation record holding `logs` | what the sign socket signed and refused (`framework.SigningRules`) (tag `0GSealSignatures`, `?after=<seq>`), one record per signature or refusal with what identifies it (a message's hash and start, a typed-data digest and domain, a transaction's hash, chain, target, value, nonce and selector), the last 1000, kept across restarts of sealed (`internal/proxy/signlog.go`) |
| `/_seal/compact` | **owner's wallet**; a delegation record holding `session` | run the harness's own compaction on the default conversation now, no restart (tag `0GSealCompact`, seat-gated): one at a time and a signed message accepted once — each refusal a 409, as is the harness's own "not now" (`internal/proxy/compact.go`, `CONVERSATION.md`) |
| `/_seal/merge` | **owner's wallet**; a delegation record holding `merge` | upstream merge (§5, *Upstream merge*). `POST` starts one — tag `0GSealMerge`, the body digest bound in, seat-gated, a signed message accepted once (kept across sealed restarts), body empty or a JSON object: 202 with the status, 409 while a merge runs. `GET` returns the current or last merge's status `{merge_id, state, reason?, source_agent_id?, task_id?, started_at, updated_at, summary?, note?, units?, deferred?}` (`deferred`: the units a committed merge left for the owner) — owner-signed like `GET /_seal/settings` (tag `0GSealMerge`, no body digest), 404 before any merge. `state` is `checking`, `pulling`, `merging`, `applying`, `committed`, `nothing-new` or `failed`. The merge runs as a harness task (`framework.TaskRunner`; 400 `unsupported_framework` for an adapter without it) (`internal/proxy/merge.go`, `merge.go`) |
| `/_seal/restart` | **owner's wallet**; a delegation record holding `session` | restart the harness (`{"layer":"harness"}`) or sealed itself (`{"layer":"sealed"}`; the loader starts it again) — tag `0GSealRestart`, seat-gated, a signed message accepted once, 202 before the restart. A sealed restart needs the layered flow and this boot confirmed as up (503 while starting; 501 outside the layered flow) (`internal/proxy/ownerrestart.go`, `ownerrestart.go`) |
| `/v1/*` | end users, owner | the harness's owner surface, reverse-proxied to the harness, only the endpoints its routes list (`framework.Route.Endpoints`) (bearer-auth; responses never proof-signed — the owner↔agent steering channel); every undeclared path 404s — there is no catch-all relay |
| `/api/*` | external callers | agent-registered services (exact path, registered over the sign socket's `/services`), reverse-proxied to the agent's loopback backend; responses buffered and proof-signed (`X-Agent-Proof`), even when the backend emits SSE. The `/api/mcp/` namespace belongs to the agent's hosted programs, published with `seal_service_publish` ([MCP_SERVICES.md](MCP_SERVICES.md)); the agent cannot register a path there |
| `/v1/responses*` | owner | long-task surface (OpenAI Responses subset): the turn is owned by a server-side id, survives dropped connections, resumes via `starting_after`, stops via `POST /{id}/cancel`. Served by the harness itself, declared as the kind `responses` (`POST /v1/responses`, `GET /v1/responses/{id}`, `POST /v1/responses/{id}/cancel`; `internal/framework/harness/spawn.go` `FrameworkRoutes`) |
| `/v1/inbox`, `/v1/events`, `/v1/activities`, `/v1/tasks`, `/v1/task-feed`, `/v1/proposals`, `/v1/schedules`, `/v1/files`, `/v1/memory`, `/v1/steer`, `/v1/sessions` | owner | declared by 0g-harness as the kinds `inbox` / `events` / `activities` / `tasks` / `task-feed` / `proposals` / `schedules` / `files` / `memory` / `steer` / `sessions`: the agent's skill proposals drafted from hired work, which the owner reviews, applies, refuses or reverts (`/v1/proposals`); the words of turns the agent opened itself (a background job finished, a reminder came due), a resumable live feed of turn, activity, inbox and reminder changes, every turn, background command and subagent with who did it (`/v1/activities`), the owner's tasks (zgh's task model: a piece of work in a session and workspace of its own, ended by an outcome record) and the feed of their changes, the owner's other sessions, the agent's reminders, and file upload into the agent's file inbox `~/inbox` (not the message inbox `/v1/inbox`) plus download and deletion of what the agent put in `~/outbox` (or of the owner's own files in `~/inbox`), a long-term memory consolidation pass on request (`POST /v1/memory/tidy`), and the owner's word for the turn already running (`POST /v1/steer`, read before that turn's next model call; queued as an ordinary turn when no owner turn runs). The SDK offers them only where they are declared (`internal/framework/harness/spawn.go` `FrameworkRoutes`) |
| `/log` + `/log.html` | ops | sealed bootstrap live log (with phase coloring) |
| `/log/agent` + `/log/agent.html` | **owner's wallet** (tag `0GSealLog`); a delegation record holding `logs` | agent subprocess stdout/stderr (live); path resolved via the adapter's `SubprocessLogPath()`. After a restart the log opens with the previous process's last 40 lines and when its log was last written (a crash's stack trace survives the restart that follows it); a process that wrote nothing passes that block on as it is, so the next restart still shows the crash |
| `unix:///run/seal-sign.sock` | **container-local agent process only** | `/sign/personal_sign` / `/sign/typed_data` / `/sign/transaction` (sign with `agent_seal_priv`; never a raw hash and never EIP-191 version `0x00`, the serve-proof's domain — see below) + `/services` (agent registers the service list that `/hello` advertises) + `/settings` (agent asks for a settings change — see below) + `/environment` (the sandbox's resource limits and use and the provider's notices, which sealed reads from the 0G runner's read-only file for the agent: `internal/proxy/environment.go`) + `/harness/restart` (a restart of the harness) + `/mcp` (the same endpoints and the credential socket's as MCP tools; the reveal socket serves its own) + `/service-host` (the agent's hosted programs: [MCP_SERVICES.md](MCP_SERVICES.md)) + `/skill-experiences` (reports of hired jobs that ran on the agent's skills, which the Harness takes for its skill proposals) |

**Delegation records.** An owner route also takes a holder-signed request:
`X-Delegation-Record` (base64 of the record's wire JSON) and
`X-Delegation-Signature` (the owner's EIP-712 signature over the record), with
the holder signing the same `X-Auth-Message` an owner signs. A record is an
`AgenticID.Delegation` v1 of kind `session` (the owner's browser, every agent
the owner owns, the fixed session preset) or `operator` (a platform acting for
the owner on the listed agents, with permissions only from
`delegations.operator_allowed`: `start`, `stop`, `status`, `session`, `logs`,
`settings`, `merge`, never `credentials`). It is verified on every request —
not fixed at boot — by `delegation.Check` against the live on-chain owner, the
record's rules (kind, agents, permissions, `issued_at`, expiry) and the
revocation state, and only for a tag the shared table `sealed_tags` names; a
tag outside it never accepts a record, so money and ownership stay with the
owner's own signature. The rules are the shared table's, in its order
(`docs/delegations.md`): the first failing one names the refusal, among them
`outside_operator_set` (an operator record listing a permission outside
`operator_allowed`), `owner_not_live_owner` and `issued_before_owner`. The
shared table is `docs/delegation-permissions.json`; sealed carries its lists in
`internal/delegation` and its tests pin every one of them against the file.

`/provision` answers `owner_since`, the unix time the live owner got the agent
(0 when it was never transferred). sealed keeps it for the life of the boot and
every record check takes it: a record issued before it is refused
(`issued_before_owner`), so a record signed before the agent last changed hands
never applies again. An absent, null or malformed value is unknown, not 0:
every record is then refused as `issued_before_owner` until a provision brings
a unix time, and sealed logs that once. The owner's own requests are not
affected. The bearer `/_seal/auth` mints under a record carries it too.
`/_seal/auth` under a record is taken once per signature: a replay within the
signature's window answers 409, as a replayed holder-signed POST does. A record
keeps at most 8 bearers and the table at most 4096 (the newest stay). The
bearer is bound to the record id, expires with the record and is re-checked on
every framework route against the live on-chain owner and the revocation
state: a transfer refuses it at once, a revocation within one heartbeat (5 min)
plus the fetch, and a mint drops the expired and revoked entries from the
table. A request or stream in flight under a record (an SSE feed or a WebSocket
upgrade included) is cancelled when a pull marks the record revoked, a session
cutoff covers it, or the record expires. The owner's own bearer is checked
first and never waits on that table. The public `/log` takes one line per
record per hour, naming only the record's kind and the route, never the holder
or the record id, and keeps its last 5000 lines.

A credential set pushed under a record must be signed by the owner's wallet
(403 `owner_signature_required`); one the owner's own signature pushes is
checked as before this contract: a set signed by another key or made for
another agent answers 400 `invalid_set`, a stale one 409 `stale_version`.

**Revocations.** The boot and then the status heartbeat fetch the attestor's
`GET /delegations/revoked?owner=<owner>&since=<next>` (the revoked ids and the
owner's session cutoff; a `session` record issued before the cutoff is
refused) and keep them in sealed's state directory, so they survive a
restart. The answer's `as_of` is the attestor's clock when it read them; the
next pull asks from `as_of` minus 60 seconds, so a revocation written while
the answer travels is not missed. Without `as_of` (an older attestor) the next
pull asks from the request's own start minus 60 seconds; the value is never
later than the request's start and never below 0. At most one pull runs at a
time: a trigger while one runs does nothing, the heartbeat skips its pull while
one runs, and a pull gives up after 20 seconds, so an attestor that does not
answer holds neither the pulls nor the heartbeat. The pull asks for the live
owner the owner routes resolve, and while that lookup fails it waits for the
next pull. While the last successful pull is older than 10 minutes, or none
has succeeded since boot, a record-signed request and a record bearer answer
503 `{"code":"revocations_stale"}` instead of being checked against
revocations that may be out of date. Such a request also starts one pull at
once, at most one every 30 seconds (a record is counted only once its own
signature verified), so the refusal ends with that pull and not with the next
heartbeat; the next request after a successful pull goes through, and the
owner's own signature and bearer are never affected.

The sandbox's preview proxy answers CORS: it sits in front of sealed's `:8080`
and answers every origin and every preflight. sealed adds only
`Access-Control-Expose-Headers: X-Agent-Proof`, which the proxy does not
expose; it sets no `Access-Control-Allow-*` header, answers no preflight
itself and never relays an upstream's `Access-Control-Allow-Origin`, so the
proxy's answer is the only one. `console_origins` in the attestor's
`GET /config` is the attestor's own allow-list; sealed does not read the list.

Exactly three surfaces are proof-signed: `/hello`, `/_seal/auth` and the
agent-registered `/api/*` services — and only when `VERIFIED_FEEDBACK_ADDR`
is usable and anchored (its `getIdentityRegistry()` is `AGENTIC_ID_ADDR`,
checked once the chain is dialled) and the agent has an on-chain identity.
Framework routes (`/v1/*`, `/v1/responses*`, any UI) — their SSE streams
included — and WebSocket upgrades never carry an `X-Agent-Proof`; an
`/api/*` backend's SSE is buffered, then signed. The proxy also drops one an
upstream backend sets, as a header or a trailer, so the header is always the
runtime's own.

`GET $SEAL_SIGN_SOCK/settings` returns provider, model, thinking and managed
route metadata (URL, format, registry version, route hash) from sealed's rendered
runtime state. It contains no API key or arbitrary framework configuration.
This differs from the owner's Postgres document, which can await reset. Before
readiness it returns 503; the public HTTP route remains owner-signed.

The agent's own `/settings` lever is deliberately asymmetric with the owner's:
it validates, renders and restarts exactly like the owner path, but persists
**nothing**, so the change lasts as long as this container and the owner's
document is what comes back after a container restart. That asymmetry is what makes
granting it safe — the agent's legitimate use is "think harder on this task",
not "permanently reconfigure yourself", and because nothing it writes
survives, it cannot configure itself into a state it will not boot from, which
is how an agent bricked itself once by hand-editing its framework config
(`internal/proxy/settings.go:120-129`). It takes a partial document and merges
it over what is in force, so the agent need not restate a pin it does not own.

The sign socket is the critical trust boundary between sealed and the
outside world (which is really the same-container agent process). The
private key never leaves the sealed process; the agent hands the
message to sign over the unix socket. The socket enforces one thing
itself, its **signing-domain invariant**: it signs only `0x19 0x45`
personal messages, `0x19 0x01` EIP-712 digests, and transactions it
assembles from fields. It never signs a raw hash and never signs
EIP-191 version `0x00` data. Serve-proofs are signed in that `0x00`
domain, bound to the VerifiedFeedbackRegistry, so nothing the agent
signs through the socket verifies as one (audit FIND-01;
`internal/proxy/sign.go` header, pinned by `sign_test.go`). Within
those shapes the socket refuses a transaction to AgenticID `update` or
`updateAt`, the drift watcher's channel (`framework.SigningRules`,
`internal/proxy/signrules.go`), and records every signature it makes and
every request it refuses, for the owner (`internal/proxy/signlog.go`,
`/_seal/signatures`). **Refusal logic lives on the agent side, constrained
by the refusal rules of the agent doc's sovereignty section**: any sign
request originating from external prompts must be refused, without
relying on "describe what to sign in plain language" heuristics,
which are easily fooled by identity phishing. See
`internal/platform/context.go` (`buildSovereignty`).

## 8. Configuration surface

sealed has two configuration surfaces and they answer to different people.
Environment variables (`internal/config`) are the **platform's**: the attestor
and the sandbox provider write them when the sandbox is created (the provider
writes `SANDBOX_SEAL_KEY`, `SANDBOX_SEAL_ATTESTATION` and `SANDBOX_PROXY_DOMAIN`
after removing every `SANDBOX_*` key the caller sent), and they describe where
the container is and what it may trust. The **owner's** surface is a separate
document that arrives on `/provision` — see "The owner's settings document"
below.

The env surface:

| env | Meaning |
|---|---|
| `SEAL_BOOT_TICKET` | random ticket injected internally by the create worker and scrubbed before framework startup. Stop/start retains the ticket but rotates the generation; reset replaces the ticket. Required by the new image; operators do not set it |
| `SANDBOX_SEAL_KEY` | container private key, written by the sandbox provider at create; Phase 0 checks it derives `SANDBOX_SEAL_ATTESTATION.pubkey` |
| `SANDBOX_SEAL_ATTESTATION` | the provider's v3 container certificate: compact JSON `{version:3, chain_id, registry_address, app_id, registered_at, seal_id, pubkey, image_hash, ts, signature}`, EIP-712 signed by the provider key (domain `0G Sandbox ImageAttestation`, version `3`, verifyingContract = TappRegistry). sealId is read from here, not a separate env, and so is the framework hash serve-proofs carry (`image_hash`). Phase 0 recovers the provider signer and pins none; other versions are rejected. Forwarded verbatim on the first `/provision` |
| `ATTESTOR_URL` | attestor's public entrypoint, `https`; used for `/provision` (exchange for agentSeal_priv), `/status` (heartbeat), `/settings/seed` and the provider registry. Its TLS key must be among the pins of the provider-signed statement from `GET {ATTESTOR_URL}/attestor-tls?provider=<provider>` (`internal/attestorhttp`) |
| `ATTESTOR_ALLOW_UNPINNED_DEV` | local development only: `true` turns the attestor TLS pinning off and allows `http`. The provider removes it, with every caller `SANDBOX_*` key, from each sealed container it certifies, which is every container the attestor creates |
| `CHAIN_RPC_URL` | RPC of the 0G chain where the AgenticID contract lives — the attestor worker injects its own `ATTESTOR_CHAIN_RPC` (mainnet for `agentdna.0g.ai`, Galileo testnet for `agentdna-testnet.0g.ai`). Public, so it must not embed a credential: sealed prints it in the boot log (`/log`, `/log.html`, owner-authenticated), and the attestor serves its source, `ATTESTOR_CHAIN_RPC`, in `GET /config` |
| `AGENTIC_ID_ADDR` | AgenticID contract address |
| `VERIFIED_FEEDBACK_ADDR` | VerifiedFeedbackRegistry **proxy** address, injected by the attestor worker next to `AGENTIC_ID_ADDR` (from its `ATTESTOR_VERIFIED_FEEDBACK_ADDR`). It is the EIP-191 version `0x00` intended validator every serve-proof signature is bound to. If it is unset, malformed or the zero address, sealed logs one `WARN` line at boot and emits **no** `X-Agent-Proof`, the same path as an agent without a chain identity. Once the chain client has dialled, sealed also reads its `getIdentityRegistry()`: unless that is `AGENTIC_ID_ADDR` (no code, a revert or an unreadable result after retries count as not), it logs a `WARN` naming both addresses and takes the same no-proof path. It never falls back to the legacy `personal_sign` wrap, which the registry rejects |
| `INDEXER_URL` | 0G Storage v1 indexer URL; used when the `dataDescription`'s indexer field is empty (§5). Public, so it must not embed a credential: it is recorded in each entry uploaded to v1 in the on-chain `dataDescription` (as the attestor records it at mint), printed in the boot log (`/log`, `/log.html`, owner-authenticated) and passed to the `0g-storage-client` download CLI as a command-line argument |
| `API_KEY` | the inference credential, forwarded by attestor in the deploy / Recreate envelope. It is read once into `settings.Resolved.APIKey` and is never part of the settings document and never persisted; scrubbed from the environment after provisioning. The harness does not receive it: sealed's inference route sets it (through the credential proxy), and the harness holds a placeholder; only for a provider sealed knows no endpoint of does the key go into the harness's environment (`internal/framework/harness/spawn.go` `holdInferenceKey`; [CONFIG_SURFACE.md](CONFIG_SURFACE.md) §7) |
| `SEAL_SECRET_ENV` | (optional) the owner's secret env (today only `API_KEY`), ECIES-sealed by the SDK to the agentSeal public key so the owner's wallet prompt shows ciphertext only (issue #166). Opened after Phase 2 with `agentSeal_priv`; applied only when its `owner` equals the live on-chain owner; wins over a plain `API_KEY`. V2 binds the provider; v3 binds its routing hash and accepted registry version/digest, reading that historical snapshot on every boot (including stop/start). Plaintext/v1 keys are compute-only. Invalid ciphertext logs `FAIL`, records `secret_env_not_applied: <reason>`, and refuses plaintext fallback and settings rendering (`internal/secretenv`). Provider mismatch requires reset with the matching key |
| `SANDBOX_PROXY_DOMAIN` + `DAYTONA_SANDBOX_ID` | used to build `AGENT_PUBLIC_URL`, in the form `http://8080-<sandbox_id>.<proxy_domain>`; the agent's own exposed port is hard-coded `:8080` by sealed proxy |

### How `AGENT_PUBLIC_URL` is surfaced to the agent

After bootstrap assembles `AGENT_PUBLIC_URL = http://8080-${DAYTONA_SANDBOX_ID}.${SANDBOX_PROXY_DOMAIN}`, it surfaces the URL through **three channels**:

1. **The `public_url` field in `/hello`'s response JSON**: the verifier can cross-check against the URL it actually requested
2. **The agent doc**: its public-URL section (`internal/platform/context.go`)
3. **`AGENT_PUBLIC_URL` in the environment** of the harness and of the backends the agent registers (`internal/framework/harness/spawn.go`, `main.go`)

In local dev when `SANDBOX_PROXY_DOMAIN` is unset, all three channels are left empty. The system still runs; the agent just doesn't know its externally-visible URL, and signed responses don't carry the `public_url` field.

### The owner's settings document

One document per agent — `{provider, model, thinking, others, versions}` —
authored by the owner, stored by attestor as an opaque blob, delivered on
`/provision` (§1), and placed by `adapter.RenderSettings` where the framework
reads it (§3). `others` is an opaque section the platform never parses: it
carries the harness's own knobs, and the platform's guarantee covers the three
named fields only; `versions` is the layered runtime's version picks
(`internal/settings/settings.go`, `Doc`).

It is *not* an env var, and it is not iData:

- **Not env**, because the sandbox envelope's env block is supplied at
  container create only, so a resumed container would come up unconfigured
  (§1). The reasoning level used to be an env var — `SEAL_OWNER_THINKING`,
  carried into the adapter on `RuntimeContext` — and that is precisely the
  arrangement this replaced.
- **Not iData**, because it passes the re-supply test in §5: it can be
  re-authored in seconds, so anchoring it on chain would only make the owner's
  configuration travel with the asset on transfer.

`settings.Resolve` turns the document into `settings.Resolved` at every render
by adding what the platform knows and the owner cannot: the endpoint (only for
platform-routed providers — a framework built-in supplies its own), the output
budget, and whether the model accepts a reasoning bound. That last split is
why a **native** provider now still gets a reasoning bound: `ModelFacts` is
true of a model whoever serves it, and it used to share one struct with
`Endpoint` behind a single `provider == "0g-compute"` check, so picking a
native provider silently dropped the bound — and an always-thinking model with
no bound reasons forever and never writes a reply
(`internal/inference/zgcompute.go:57-85`).

Three writers in normal operation, three different authorities, and they are
not interchangeable:
attestor's owner-signed `POST /settings` is the durable one (takes effect next
boot), the container's `POST /_seal/settings` is the owner's hot path
(immediate, not persisted), and `POST $SEAL_SIGN_SOCK/settings` is the agent's
own lever (immediate, never persisted — §7). A fourth writer exists only for
agents whose pin sits in a retired chain role (§6): the container's own
agentSeal-signed `POST /settings/seed`, which attestor accepts once, on a row that has never been
configured. Full table, message formats and the migration path:
[CONFIG_SURFACE.md](CONFIG_SURFACE.md).

## 9. Status reporting and heartbeat

From Phase 4 onward, sealed continuously reports `/status` to
attestor. The attestor side persists the `last_heartbeat` column and
uses missing-heartbeat detection as a passive backstop (see the sweep
section in the attestor README).

### Three things, one diagram

| Role | Writes or reads `currentStatus` | When it runs |
|---|---|---|
| **`currentStatus`** (`status.go`) | — the shared state itself | The **single source of truth** shared between `runHeartbeat` and `handleDrift`: the current severity (`running` / `warning` / `error`) + message |
| **`handleDrift`** (`main.go`) | **writes** | watcher's 30s tick runs drift + `uploader.Apply`, classifies the result, and writes into currentStatus. On warning / error state transitions, it **also immediately** POSTs `/status` itself rather than waiting for heartbeat |
| **`runHeartbeat`** (`main.go`) | **reads** | every 5 minutes, a ticker reads the current `currentStatus` and POSTs it to attestor. This is the heartbeat that keeps attestor seeing the deployment as alive and at what severity |

In one line: **handleDrift decides "what state are we in right now"; runHeartbeat handles "tell others periodically"**. They don't overwrite each other because they read and write the same `currentStatus`; whatever one updates, the other will see next time.

On the attestor side, the worker sweep reconciles a deployment with no `/status` for 15 min against its sandbox (see the attestor README): a started sandbox whose `/healthz` is unreachable too is marked `Failed` and deleted, with a `ContainerFailed` event. A report can only arrive while the provider serves the attestor TLS statement, so the sweep does not act on a stale heartbeat while the provider serves none, nor for 15 min after it serves one again.

### `handleDrift`'s three-severity scheme

`handleDrift` is the callback fired by watcher after every tick that
detects drift. It calls `uploader.Apply` to push the drift on chain
and writes `currentStatus` based on Apply's return. What it classifies
is **"what happened when we tried to commit drift on chain"**, which
includes things like agentSeal wallet running out of gas
(insufficient gas → `chain.Update` tx won't go in → Apply fails), so
wallet balance falls under its scope too.

A failed commit is never an `error`: the agent runs and answers, only its
latest data is not on chain yet, and an `error` report would make the
attestor show it offline (its container stage failed) and the CLI refuse to
chat. Apply's outcomes:

| Apply outcome | status | When reported | Failure counter |
|---|---|---|---|
| **success** (drift on chain, or no drift) | `running` | reported on the transition back | cleared; the retry backoff starts over |
| **failure, owner-recoverable** — typical: agentSeal wallet out of gas | `warning`, "agent data not committed to chain: …" | **immediately** | counted |
| **the storage account does not take or give data** | `warning`, "storage refused: <reason>" | **immediately** | counted |
| **the storage account takes nothing, and the save went to v1** (nothing on v2 yet) | `warning`, "storage refused: <reason>" | **immediately** | cleared |
| **the attestor takes the next commit later** (`commit_running`, `commit_pace`) | unchanged | not reported; every commit is held back until then | not counted |
| **failure, other** — typical: 0g-storage upload timeout, RPC anomaly, indexer unreachable | `warning`, "agent data not committed to chain (N attempts): …" | after **5 consecutive** failures, so a single network blip does not show | counted |

`status.go::severityOf` tells the owner-recoverable causes ("insufficient
funds", a data-less revert of the seal wallet's own transaction) from the
rest; `commitretry.go::commitFailureStatus` turns either into the warning.
Every failure is also checked against the seal wallet (`fundsShortfall`):
when its balance is under the failed step's gas (a storage submit 450k under
0G Storage v1, none under v2; an update 350k, none when the attestor sends it; the largest measured on Galileo,
rounded up) at the current gas
price, it is the funds case at once, and the warning names the wallet and
both amounts ("the agent's wallet 0x… has 0.10 OG, about 0.90 OG is needed
for its next transaction"). That covers a failure whose error names no
cause, and replaces an "insufficient funds" error's own amount, which is the
blob's storage fee (a few wei), not what a commit needs. If the balance
cannot be read, the error's own grading stands.

Retries back off (`commitretry.go`): after n consecutive failures of the same
content the next attempt waits 30 s·2^(n-1), at most 30 min; new content to
commit is tried on the next tick, and a success starts over. A retry uploads
only what the failed attempt did not (`internal/uploader/pending.go`): the
blobs an attempt uploaded before a later upload or the update failed are
reused, with the data key minted for a role not yet on chain, so each blob
is paid for once. Content that comes back to what an earlier commit of the
boot held (a memory added and removed again, a change undone) is committed by
reference to the blobs uploaded then, under the same data key, whatever path
an entry is at (`internal/uploader/uploaded.go`): only the update is sent.
Both are kept in memory for the boot.

### `runHeartbeat`'s 5-min ticker

After Phase 4, `main.go` starts a goroutine that calls
`currentStatus.Get()` every 5 minutes and POSTs `/status`. Upload
failures only log and don't affect the process; the attestor's 15-min
threshold is the backstop.

### Where serve-proof's `data_hash` comes from

The serve-proof envelope's `data_hashes` is a **flat list of the `data_hash`
roots** the TEE was running. Internally, each role in `currentSnapshot` tracks
two fields:
- `content_hash` = sha256(local plaintext) — used for drift detection only, **not**
  carried in the envelope
- `data_hash` = the hash of the encrypted blob on 0g-storage, its v1 root or its
  v2 data hash (what the chain references) — this is what goes into the envelope's `data_hashes`

Drift detection uses only `content_hash`, but serve-proof has to
carry `data_hash` so verifiers can cross-check that "what's on chain
== what I'm running now." `data_hash` has two sources:

1. **This sealed instance uploaded the role's encrypted blob itself**: `RecordChainUpload` writes `currentSnapshot[role].DataHash = <newly uploaded root>`
2. **This instance never uploaded, but the local plaintext matches what's on chain**: `state.go::UpdateCurrentSnapshot` falls through. If `prev.DataHash == ""` and `contentHash == chainSnapshot.ContentHash` and `chainSnapshot.DataHash != ""`, it copies `chainSnapshot[role].DataHash` into currentSnapshot. Semantics: local plaintext matches what's on chain, so the on-chain storage root is the data_hash we can vouch for right now

Path 2 covers every role this boot restored from chain and has not changed
since — a persona the agent never edited, say: this instance never uploaded
it, but the chain holds it. Without path 2, that role's data_hash would be
missing from the envelope and verifier would mark it ✗.

An exhausted supervisor pins process failure as error. Upload success or a heartbeat cannot clear it; only an explicit restart that actually reaches Running releases that failure, preventing a dead framework from being marked online.
