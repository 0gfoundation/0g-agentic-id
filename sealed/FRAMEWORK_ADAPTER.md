# sealed Framework Adapter Contract

> 中文版见 [FRAMEWORK_ADAPTER.zh.md](FRAMEWORK_ADAPTER.zh.md)。

This document is the contract of the `framework.Framework` adapter seam:
what an adapter implements to run an agent framework inside a Sealed
Sandbox, what sealed provides around the framework process, and what lies
outside sealed. sealed runs one adapter, `0g-harness`
(`internal/framework/harness/`): the platform's own harness, composed from
DeepSeek Harness (DSH) plugins and run by sealed as the framework process.
It is the reference implementation throughout; §14 describes it, and its
composition and capability tiers are documented in
`internal/framework/harness/README.md`.

The authoritative source is the code:
[`internal/framework/framework.go`](internal/framework/framework.go) and
[`internal/framework/tasks.go`](internal/framework/tasks.go) define the
interfaces; this document explains the semantics, invariants, and call
sites that the Go doc comments can only hint at. If this document and the
code disagree, the code wins — and please file an issue.

Prerequisite reading: [ARCHITECTURE.md](ARCHITECTURE.md) §1 (boot
sequence), §4–5 (snapshot pair + evolution pipeline). This document
assumes you know what iData, roles, and the watcher/uploader loop are.

---

## 1. The division of labor

Implementing an adapter buys your framework the full AgenticID lifecycle
without touching any crypto or chain code:

| sealed core owns | your adapter owns |
|---|---|
| RA provisioning, `agent_seal_priv` custody | mapping iData roles ↔ your on-disk layout |
| chain reads/writes (`intelligentDatasOf`, `update` txs) | spawning / stopping your framework process |
| 0g-storage upload/download, AES-GCM + ECIES | producing canonical plaintext bytes per role |
| the `:8080` reverse proxy + `X-Agent-Proof` signing | health probes for your process |
| the agent-only sign socket (`/run/seal-sign.sock`) | surfacing runtime facts (sign socket path, public URL, chain identity) to the agent, in whatever way your framework consumes context |
| drift detection (30s watcher) + wholesale `chain.Update` | deciding what counts as agent state (vs runtime noise) |
| process supervision, restart backoff, attestor heartbeat | the owner-auth payload (`AuthResponse`) |
| the owner's settings document: fetching it at `/provision`, parsing it, and re-resolving it against the live model catalog on every spawn | putting that resolved document where YOUR framework reads it (`RenderSettings`) |

Your adapter never sees `agent_seal_priv`, never talks to the chain, and
never encrypts anything. It converts between **canonical plaintext bytes**
(what sealed hashes, encrypts, and anchors on chain) and **your framework's
native disk/memory state** — in both directions.

## 2. Where the seam is, exactly

`framework.Framework` (in `internal/framework/framework.go`) is the
contract. Five sealed components consume it, each through a narrow slice:

| Consumer | Methods it calls | When |
|---|---|---|
| bootstrap (`main.go`) | `Roles`, `Defaults`, `Restore`, `RestoreEntry`, `HandleLegacy`, `SeededSettings` (optional), `EvolutionFor` (snapshot seeding) | once, Phase 3 |
| manager (`internal/manager`) | `Start`, `Stop`, `Liveness`, `Readiness`, `MonitorExit`; `RenderSettings` indirectly, through `StartParams.PreStart` | Start once; probes every 5s; Stop/Start on restart & reload; **PreStart before every one of those spawns** |
| watcher (`internal/watcher`) | `Roles`, `EvolutionFor` | every 30s tick |
| uploader (`internal/uploader`) | `Roles`, `Defaults`, `EvolutionFor`, `LoadEntry` | on drift, inside `Apply` |
| proxy (`internal/proxy`) | `AuthResponse`; `RenderSettings` again, through the appliers `main.go` registers | on each verified `POST /_seal/auth`; on each accepted `POST /_seal/settings` (owner) and `POST $SEAL_SIGN_SOCK/settings` (agent) |

### 2.1 What is abstract, and what lies outside sealed

`manager`, `watcher`, `uploader`, `proxy`, `state`, `manifest`,
`dataplane`, `chain` and `platform` hold only the interface (or a narrow
subset of it). Two files of package `main` name the adapter: `main.go`
constructs it (`harness.New()`, before `privsep.Harden`, which must see the
tree the adapter declares), and `legacy_migration.go` converts an agent
minted on a retired framework (LEGACY(framework-migration), §3).

- **One adapter per build.** sealed builds the 0g-harness adapter alone.
  There is no adapter registry, and nothing in an agent's iData selects an
  adapter: every agent that boots on this sealed is interpreted by it.
- **Per-framework behaviours** are optional capability interfaces the
  core type-asserts and degrades without (§2.2). Service exposure is not
  one of them: it is a sealed platform capability — agents register
  services via `POST $SEAL_SIGN_SOCK/services` and sealed routes + signs
  them through `/hello` and the proxy; adapters declare no manifest.
- **The image and what runs on it.** `images/harness/Dockerfile` builds
  the image: base and the loader, with neither the sealed program nor a
  harness package. The loader runs the sealed program the trust registry
  lists, and sealed installs the harness package it runs by hash
  (`framework.LayeredRuntime`); both are published on the `artifacts`
  release ([LAYERS.md](LAYERS.md) §1, §5).

- **The owner's configuration is core-owned end to end but the last
  step.** attestor stores the owner's settings document as an opaque blob
  and ships it down the `/provision` response, ECIES-encrypted to the same
  container pubkey that already carries `agent_seal_priv`
  (`internal/provision/provision.go`). `internal/settings` parses it into a
  `Doc` and `settings.Resolve` adds what only the platform can know for this
  boot — endpoint, output budget, whether the model takes a reasoning bound
  (§5.5). The only framework-specific step left is `RenderSettings`, because
  only your adapter knows your framework's dialect. Nothing about this is in
  your adapter's `Roles()`.

Outside sealed:

1. **Trust registry listing**: the image hash, the sealed program and the
   harness package are each checked against the trust registry's list for
   its kind ([LAYERS.md](LAYERS.md) §2, §10): an image off its list gets no
   agent key, and no sealed program or harness package off its list runs. A
   rebuild of any of them is a new listing.
2. **Attestor deploy**: the deploy API is WYSIWYS — clients ship the
   agent's COMPLETE iData (the owner signs the exact minted bytes; attestor
   synthesizes nothing). The default iData is the `persona` seed alone
   (§5.4), built by the clients (SDK `defaultIData()`, the console's deploy
   form). attestor records the framework on the deployment row: the first
   `ATTESTOR_FRAMEWORKS` entry (`deploy_framework`,
   `attestor/crates/shared/src/i_data_validate.rs`). LEGACY(framework-migration):
   an iData that carries a `framework` entry must carry exactly one, naming a
   framework the attestor serves.

### 2.2 Companion and optional interfaces

- **`manager.Adapter`** = `framework.Framework` + `MonitorExit(onExit
  func(err error))`. MonitorExit must invoke `onExit` (from a goroutine)
  exactly once when the process you spawned exits, with the `cmd.Wait`
  error. The manager treats a **non-nil error as a crash** (restart
  immediately) and a **nil error as a hint only** (defer to the liveness
  probe — frameworks that self-restart by fork-exec'ing a replacement
  child exit 0 while a child keeps the port; racing them causes
  crashloops). `main.go` holds the adapter as a `manager.Adapter`, so in
  practice MonitorExit is mandatory.

Optional capability interfaces (in `framework.go` and `tasks.go`; the core
type-asserts and degrades gracefully when absent). 0g-harness implements
every one of them:

| Interface | Method | Consumed by | Without it |
|---|---|---|---|
| `SubprocessLogProvider` | `SubprocessLogPath()` | proxy `/log/agent` | log page reports unavailable |
| `RouteProvider` | `FrameworkRoutes() []Route` | proxy: forwards only the declared prefixes (longest prefix wins; `Route.Endpoints`, when set, narrows a route to its listed requests), never signs them, and lists them by `Kind` on `/hello` (§11 step 11) | every framework path 404s — there is no forward-all fallback |
| `LegacySettingsSeeder` | `SeededSettings()`, `SeedFromLegacy(role, read)` | bootstrap, right after round C, only when the stored settings document names no model. In a later boot of the same container round C calls no `HandleLegacy`; `SeedFromLegacy` then recovers the pin alone and leaves the disk as it is | an agent whose pin lives only in a chain entry outside `Roles()` keeps none (§5.5) |
| `SessionClearer` | `ClearSession(ctx)` | `POST /_seal/clear` (owner-signed) + CLI `/clear`, followed by a process restart | the route answers 501 — history is client-held, nothing server-side to clear |
| `SessionCompactor` | `CompactSession(ctx) (note string, err error)` | `POST /_seal/compact` (owner-signed, single-flight, replay-refused) + CLI `/compact`: run the framework's OWN compaction now, no restart; the note is shown to the owner. Wrap `framework.ErrCompactRefused` when the framework declines for now (busy, changed) — the owner gets a 409 to retry, not a failure; wrap `framework.ErrCompactUnsupported` when the installed framework version lacks what your adapter uses to trigger compaction — a 501, as without the interface | the route answers 501 — the framework cannot be asked to compact from outside |
| `Preparer` | `Prepared(ctx) error` | bootstrap, after `Start`: the agent is reported as running once it returns nil (§6). `framework.ErrNoReadySignal` when the installed framework version cannot say it | a fixed 5 seconds after `Start` |
| `UncommittedKeeper` | `KeepsUncommitted(role) bool` | bootstrap round A: a boot of the same container leaves a named role on the disk as it is, without reading it from the storage, when the chain is at a version this container has read or handed in before (`synced.go`); the watcher then commits what the agent changed. Name only content the agent writes, never platform-owned state | every boot restores the chain version over the disk |
| `BearerTranslator` | `TranslateBearer(token) (frameworkToken string, ok bool)` | proxy, on routes whose `Auth` is `bearer`: only a request carrying the owner's token is forwarded, with the framework's token in its place, so the framework never sees the owner's. `AuthResponse` then hands out the owner's token, not the framework's | the token `AuthResponse` returns is forwarded as-is |
| `PlaintextCommitter` | `CommitsPlaintext() bool` | uploader: every entry it uploads carries a salted sha256 commitment to its plaintext in `dataDescription` (`LAYERS.md` §7.1) | no commitments |
| `ServiceFieldLimiter` | `ServiceFieldLimits() (description, inputExample int)` | proxy, on service registration: a longer description or input example (bytes) is refused | no length caps |
| `SigningRules` | `AppliesSigningRules() bool` | sign socket: refuses a transaction to AgenticID `update` / `updateAt` (the drift watcher's channel), and records every signature and refusal for the owner (`GET /_seal/signatures`). Set `RuntimeSnapshot.SigningRules` too, so the agent doc says so | the socket signs within its three shapes and keeps no record; `/_seal/signatures` is 404 |
| `RuntimeTools` | `ServesRuntimeTools() bool` | sign and reveal sockets: `POST /mcp` serves their endpoints (and the credential socket's) as MCP tools, which your framework registers from `tools/list` and calls back with `tools/call`. Set `RuntimeSnapshot.SealTools` too, so the agent doc names them. 0g-harness registers them with its `seal-tools` plugin | `/mcp` is 404 |
| `LayeredRuntime` | `UseHarness(hash, dir)`, `HarnessHash()`, `InferenceTarget()` | bootstrap and `layered.go`: which harness package `Start` runs (the image ships none, so `Start` fails until one is set), switching packages by the version rule, and serve-proof v2 (`LAYERS.md` §5, §7) | the framework the image installed runs; serve-proofs stay v1 |
| `TaskRunner` | `TaskHome()`, `CreateTask(ctx, spec)`, `Task(ctx, id)`, `ArchiveTask(ctx, id)` | the upstream merge (`internal/merge`, `POST /_seal/merge`): the merge runs as a background task of your framework, its workspace below `TaskHome()`, and is read until done, failed or archived. 0g-harness runs it through its `/v1/tasks` | `/_seal/merge` answers 400; the agent cannot merge its upstream |
| `EntryRemover` | `RemoveEntry(ctx, role, path)` | the upstream merge's apply step: a unit the merge deletes — a manifest entry by its path, or a leaf role back to its default (path `""`). Needed with `TaskRunner` | no merge (as without `TaskRunner`) |
| `BusyReporter` | `Busy(ctx) (bool, error)` | the upstream merge, before it restarts the framework to take a merged persona: a framework that is working (or cannot say) is not restarted, and the owner is told the change takes effect at the next restart | the merge restarts the framework without asking |

Declare compile-time assertions for everything you implement
(`var _ framework.SigningRules = (*Adapter)(nil)`) — silent
non-implementation of an optional interface is a feature quietly off.

**`Version(ctx)`** is in the interface but has **no caller** in production
code. Implement it as a static read (§5.1).

## 3. Roles and Shapes

A **role** is one iData entry on chain: a named slice of the agent's
persistent state that you own end-to-end. `Roles()` declares your set as
`RoleSpec{Name, Shape}`.

Two shapes (`framework.Shape`):

- **`Leaf`** — the role's on-chain iData points to one encrypted blob
  whose plaintext IS the role's canonical bytes (e.g. 0g-harness's
  `APPEND_SYSTEM.md`).
- **`DirectoryManifest`** — the iData points to an encrypted *manifest*
  (see §4) whose entries each point to their own encrypted content blob.
  Use this for anything directory-shaped or large: it buys per-entry
  incremental upload (an unchanged 5MB skill is never re-uploaded).

Conventions and rules:

- **Naming**: trailing `/` for manifest roles, no slash for leaves
  (`skills/` vs `APPEND_SYSTEM.md`). Informational only — `Shape`
  is authoritative — but follow it; tooling reads role names.
- **Do not declare a role for your framework's config file.** Anchoring a
  derived artifact on chain hands a mint-time copy back to an agent whose
  configuration has since changed, so a fix shipped after mint would stop
  at that copy. Rendering the configuration from the owner's settings
  document on every spawn makes the same fix reach every agent on its next
  Start (§5.5). 0g-harness declares `APPEND_SYSTEM.md`, `skills/`,
  `memory/` and `memory-public/` (§14), and its settings reach the harness
  as process environment, not as a file.
- **No role is reserved by the protocol.** An agent minted with a
  `framework` entry carries it on chain until its next commit. At boot it
  is an undeclared role, so it reaches `HandleLegacy`, which in 0g-harness
  logs and ignores it. Its next commit leaves it out: the uploader rebuilds
  the entry list from `Roles()`, and the contract's `update` replaces the
  whole list (as with the `persona` seed, §5.4). An agent that never commits
  keeps the entry, and it is ignored at every boot.
  LEGACY(framework-migration): first in round C, `convertRetiredFramework`
  (`sealed/legacy_migration.go`) reads the entry's `name`. None, `0g-harness`
  or its old name `dsh`: nothing to convert. `openclaw`, `hermes` or
  `prime-agent`: the agent's roles are converted at that boot
  (`internal/framework/harness/legacy`, `docs/framework-migration.md`), and
  the conversion's first commit leaves the `framework` entry out. Any other
  name, or an entry that does not parse: the boot stops, because 0g-harness
  cannot read that agent's data.
- **No required roles.** `RoleSpec` deliberately has no `Required` field:
  sealed treats every role as optional and substitutes `Defaults(role)`
  when chain has no entry. "What must the owner provide at mint" is
  enforced by attestor, not by sealed.
- **Duplicate roles on chain are a hard fail.** Bootstrap refuses to start
  if two iData entries carry the same role — identity would be undefined.
- **Unknown roles do not error.** `Restore` on a role you don't recognize
  should log and return nil (see §5.4 `HandleLegacy` for where undeclared
  roles actually go).

### 3.1 `Defaults` and the "absent-on-chain" invariant

`Defaults(role)` returns the canonical **empty** plaintext: an empty
manifest (`{"schema_version":1,"kind":"directory_manifest","entries":[]}`)
for manifest roles, your natural zero value for leaves (`nil` where no
default is meaningful, as 0g-harness returns for `APPEND_SYSTEM.md`).

The uploader enforces a two-way invariant with it:

> **plaintext == Defaults(role) ⟺ the role has no iData entry on chain.**

On every `Apply`, roles whose current plaintext hashes equal
`sha256(Defaults(role))` are *omitted* from the wholesale `update` tx —
so "reset to default" makes the chain entry disappear, and a fresh agent
with all-default state has a minimal on-chain footprint. (The contract takes
no empty list: when every role is at its default, the first directory role
goes on chain with its default content.) Your `Defaults`
must therefore be byte-stable forever (it's compared by sha256) and
`Restore(role, nil)` must produce exactly the disk state whose
`EvolutionFor` round-trips back to those default bytes — otherwise every
boot generates phantom drift and spurious chain writes.

## 4. The manifest format (DirectoryManifest roles)

Defined in `internal/manifest`. The plaintext is deterministic JSON:

```json
{
  "schema_version": 1,
  "kind": "directory_manifest",
  "entries": [
    {
      "path": "MEMORY.md",
      "kind": "file",
      "content_hash": "0x<sha256 of plaintext>",
      "size": 1234,
      "storage_ptr": {"root_hash": "0x…", "size": 1290}
    },
    {
      "path": "my-skill/",
      "kind": "dir",
      "content_hash": "0x<sha256 of deterministic tar.gz>",
      "size": 51200,
      "storage_ptr": {"root_hash": "0x…", "size": 51260}
    }
  ]
}
```

- Entries are **sorted by `path`**; marshaling is field-order stable.
  Identical disk state must produce identical bytes — the watcher's
  sha256 comparison depends on it.
- `kind: "file"` → the entry blob's plaintext is the raw file bytes.
  `kind: "dir"` (path ends in `/`) → the blob is the **deterministic
  tar.gz** of the subtree (`manifest.PackDir`: sorted walk, zeroed
  timestamps/owners). Never shell out to `tar czf`.
- All entry blobs share the parent role's `data_key` and indexer; there
  are no per-entry crypto or indexer overrides.

**The two plaintext forms — the #1 phantom-drift trap.**
`EvolutionFor` must emit the **empty-ptr form**: every `storage_ptr`
zeroed. The uploader fills the pointers (reusing old ones for entries
whose `content_hash` didn't change), and that **filled-ptr form** is what
gets encrypted and anchored on chain. At next boot the chain hands back
filled-ptr bytes; sealed runs `manifest.StripStoragePtrs` before hashing
so `chainSnapshot` is seeded with the empty-ptr hash. If your adapter ever
hashes or emits the filled form, every restart looks like drift and
re-uploads the entire role.

## 5. Method-by-method contract

Grouped by pipeline stage. "Caller" refers to the table in §2.

### 5.1 Identity: `Name`, `Version`

`Name()` is the static adapter id (`0g-harness`), the framework name
`ATTESTOR_FRAMEWORKS` serves (§11 step 8). `Version(ctx)` is a best-effort
probe of the installed version: a static read (a `package.json`, a version
file in the checkout), never a framework CLI run, because sealed runs as
root and root runs no framework CLI (step 7 of §11). It has no production
caller (§2.2); 0g-harness returns the last entry of its version list
(`whitelistMax()`).

### 5.2 Restore direction: `Restore`, `RestoreEntry`

`Restore(ctx, role, plaintext)` lands one role's plaintext onto your
disk/memory. Requirements:

- **Commutative across roles + idempotent per role.** Each role must own
  a disjoint slice of disk; any permutation of Restore calls over a set
  of roles yields the same final state, and re-Restoring the same bytes
  is a no-op. Bootstrap's three-round order (§6) depends on this.
- `plaintext == nil` means "chain has no entry": apply `Defaults`.
- For manifest roles, `Restore` receives the (filled-ptr) manifest bytes
  and should parse/record them but **must not fetch entry blobs** — the
  caller downloads + decrypts each entry and feeds it to
  `RestoreEntry(ctx, role, path, plaintext)` (file bytes for file
  entries, a `PackDir` tar.gz to extract for dir entries).
- Restore runs **before** `Start` — your framework process is not up yet.
  Don't call your framework's APIs here; write files.

### 5.3 Evolution direction: `EvolutionFor`, `LoadEntry`

`EvolutionFor(ctx, role)` reads current disk/memory state and returns the
role's canonical plaintext. It is called on **every 30s watcher tick for
every declared role**, plus twice at bootstrap for baseline seeding. Hard
requirements:

- **Deterministic**: identical state ⇒ identical bytes (stable field
  order, sorted entries, empty-ptr manifests).
- **Round-trip stable**: `EvolutionFor` after `Restore(x)` must reproduce
  `x` (for leaves) / `StripStoragePtrs(x)` (for manifests). Anything your
  runtime *injects* into a tracked file must be stripped back out here, so
  per-sandbox facts never leak into the on-chain identity. Better: inject
  nothing into a tracked file (§13 point 2) — 0g-harness never does, so it
  has nothing to strip.
- **Filter runtime noise.** If your framework writes non-identity keys
  into a tracked file (logs, session caches, wizard flags), use an
  **allowlist** of identity-bearing keys, not a denylist — future
  framework versions will add keys you didn't anticipate, and each one
  becomes phantom drift under a denylist. This applies to a TRACKED role
  that is a key-filtered file; your framework's own config file is not a
  role at all (§3, §5.5), so there is nothing to filter there.
- **Cheap.** It runs every 30s per role; probe-heavy work should be
  cached or amortized.
- Return `framework.ErrUnsupportedDim` for unknown roles (callers skip,
  don't fail).

`LoadEntry(ctx, role, path)` is the per-entry inverse of `RestoreEntry`:
the uploader calls it for each manifest entry whose `content_hash`
changed, to get the plaintext to encrypt + upload. Its bytes must hash to
exactly the `content_hash` your `EvolutionFor` manifest declared for that
path (same stripping applied), or uploads will loop.

### 5.4 Seed ingestion: `HandleLegacy` and the `persona` role

Bootstrap calls `HandleLegacy(ctx, role, plaintext)` once per chain iData
entry whose role is **not** in `Roles()`. It runs **after** all
declared-role Restores, so an ingestion reliably overwrites defaults.
Must be idempotent; unknown roles must be logged and ignored (return
nil), never an error — chains may carry experimental roles, and refusing
to boot over one is worse than a partial migration.

**`persona` is the protocol seed role, and ingesting it is mandatory.**
The attestor is framework-agnostic and synthesizes nothing (WYSIWYS —
what the owner signs is what gets minted); the deploy client (SDK
`defaultIData()`, the console form) builds exactly one neutral seed —

```json
{"system_prompt": "You are <name>. <description>\n",
 "inference": {"provider": "0g-compute", "model": "0gm-1.0-35b-a3b"}}
```

— and the attestor never speaks any framework's config schema. Your
adapter is the translator for the **`system_prompt` half**: map it onto
your own path-driven artifact (0g-harness → `APPEND_SYSTEM.md`). An adapter
that ignores `persona` silently drops the owner's mint-time prompt.

The **`inference` half is not yours to persist.** The owner's settings
document owns the pin (§5.5), and `RenderSettings` rebuilds the framework's
configuration from it before every spawn, so anything an ingestion writes is
overwritten moments later. Keeping a copy would only create a second source
of truth, and the stale one wins on exactly the boots where the document is
empty. 0g-harness hands the seed's pin to the platform instead
(`seedFromPersona`, through `LegacySettingsSeeder`), and `main.go` uses it
only when the stored document names no model (§5.5); nothing is written to
disk. If your framework can't honour part of a seed, log it and keep your
default rather than writing config your framework can't resolve.

Note the asymmetry: ingested roles are read-only inputs. The uploader
drops any chain entry outside `Roles()` from the next wholesale
`update`, so `persona` is consumed at first boot and disappears from
chain at first drift-commit, leaving the path-driven roles as the
durable form.

### 5.5 Settings: `RenderSettings`

`RenderSettings(ctx, s settings.Resolved) error` puts the owner's
configuration where THIS framework reads it — for 0g-harness, the harness
process's environment (`settingsEnv` in `harness/settings.go`); it renders
no file. It is the one piece of the configuration channel that cannot be
shared, because only your adapter knows your framework's dialect.

**What you are handed.** `settings.Resolved` is the owner's document plus
what the platform computed for this boot; none of the computed half is ever
persisted, because a stored copy goes stale and then fights the computed
value (`settings/settings.go` package doc).

| Field | What it is |
|---|---|
| `s.Provider`, `s.Model`, `s.Thinking` | what the OWNER chose |
| `s.Others` (`json.RawMessage`) | the owner's opaque per-framework overlay (`others` in the document); the platform never parses, validates, or promises to keep it working across a framework upgrade |
| `s.Facts` (`inference.ModelFacts`) | what is true of the model whoever serves it: context window, output budget, whether it accepts `reasoning_effort`, and `CatalogSourced` |
| `s.Endpoint` (`*inference.Endpoint`) | non-nil **only** when the platform routes this model; nil for a framework built-in, which brings its own wiring |
| `s.APIKey` | this boot's model key: the owner's key for this provider from the credential set (`cred <agent> set model`), else the key handed over at create/reset (`modelkey.go`); never part of the document, never persisted |

Provider definitions come from the signed platform registry;
`internal/inference/providers.json` is the built-in seed. Runtime renders
use `ResolveForRegistry` and must handle its error before touching configuration.
Do not substitute endpoints or keys from compute for another managed provider.
See [provider extension and image rollout](../sdk/typescript/PROVIDERS.md).

The Facts/Endpoint split is load-bearing: `Facts` apply to every provider,
and only `Endpoint` is gated on routing, so a native provider still gets a
reasoning bound. A render that gates the bound on the provider being
platform-routed runs an always-thinking model unbounded on a native provider
(`TestRenderSettings_NativeProviderStillGetsTheEffortBound`).

Three accessors carry the gating you must not re-invent:

- `s.Effort() (level string, decided bool)` — **three outcomes, and
  collapsing any two is a live bug.** `("high", true)`: apply this level.
  `("", true)`: CLEAR any level, because the catalog says this model rejects
  `reasoning_effort` and sending it is a hard 400. `("", false)`: LEAVE
  whatever is there alone — the catalog was unreachable or silent, so the
  platform knows nothing. Folding "unknown" into "clear" means an outage boot
  strips the bound off an always-thinking model, which then reasons without
  end and never writes a reply: measured live on glm-5.3 at 23k characters of
  reasoning over ten minutes, zero visible output, stream killed upstream.
- `s.PersistableMaxTokens() int` — 0 means "write nothing". It returns 0
  whenever the facts are not catalog-sourced, because a heuristic 8192
  written to disk during an outage looks hand-set forever after and starves a
  reasoning model's shared thinking+reply budget (live on agent 404: three
  ~6-minute turns, `textLen=0`).
- `s.RequestMaxTokens() int` — the budget to configure as the framework's
  per-request `max_tokens`: `PersistableMaxTokens()` capped at
  `settings.RequestOutputCeiling` (32768), same 0 for "write nothing". Use it,
  never the raw catalog value, for anything sent on every request: the
  catalog's `max_completion_tokens` is a capability, and wherever a server
  checks prompt + budget against the context window it can take most of the
  window (`CONFIG_SURFACE.md` §3.2). A 0 has two readings, told apart by
  `s.Facts.CatalogSourced`: the catalog was unreachable — like `Effort()`'s
  `("", false)`, "unknown", not "clear" — or it answered with no budget for
  this model, and there is nothing to keep. A render that EDITS a file in
  place must also remove a budget it wrote for a different model, or a switch
  to a model with a lower output limit fails every request. 0g-harness builds
  its environment from scratch at every spawn, so there is no earlier budget
  to keep or remove (`settingsEnv`).

#### Rule 1 — idempotent

Same `Resolved` in, same bytes out. The interface states the reason as the
drift hash (`framework.go`, `RenderSettings`): the watcher hashes every
tracked role's canonical plaintext, and a non-deterministic render inside one
would report drift on every 30s tick.

0g-harness renders environment variables, not a file, so nothing it renders
is inside a tracked path; it is idempotent anyway (`settingsEnv` collects the
variables in a map and emits them sorted; `TestRenderSettings_Idempotent`).
The render runs on every spawn, and output whose bytes differ boot to boot is
output nobody can reason about — including on a catalog-outage boot, because
carrying facts forward must itself be a fixed point.

#### Rule 2 — platform values win, and ordering is what makes them win

Apply `s.Others` **first**, then write the platform-owned keys over it:
endpoint wiring, the effort bound, the output budget, and any credential or
per-boot token.

Ordering, not an exclusion list, is what stops an overlay disabling a platform
protection — pinning a stale base URL, or turning off the reasoning bound the
`Effort()` tri-state exists to protect. An exclusion list has to be maintained
key by key, and the key it silently stops covering is the one added next.
0g-harness states this at its own merge site: the ordering is belt-and-braces
there, since `parseKnobs` reads only keys it knows and emits each under a
fixed name, but the ordering is what keeps that true when a knob is added,
with nobody maintaining a list (`harness/settings.go` `settingsEnv`;
`TestRenderSettings_OverlayAppliedButPlatformWins`).

The corollary the gating above forces: **a value the platform does not
actually know is not written, and does not erase what is already there
either.** Write a platform key from `Facts` only when `CatalogSourced`; a
render that edits a file in place carries the previous entry's value forward
otherwise, and omits what has never been known, so your framework applies its
own default rather than a number sealed invented and left looking hand-set.
0g-harness writes `SEAL_MODEL_MAX_TOKENS` only for a catalog-sourced budget
and `SEAL_MODEL_EFFORT` only for a decided level, and leaves each unset
otherwise (`settingsEnv`).

One more consequence of owning these bytes: **read your pin back from what
you rendered, not from a file you wrote.** 0g-harness's `Start` takes
provider and model from what `RenderSettings` stashed and refuses to start if
no render has run (`TestStart_WithoutRenderSettingsFails`); a pin read back
from a file would let an agent edit re-point inference.

#### Three things that must never come out of the owner's overlay

1. **A per-boot credential the platform writes *after* the render.**
   Ordering cannot protect a key the render itself does not write: a later
   render that merged an owner-supplied value for it would overwrite the live
   credential instead of being overwritten by it. Drop such a key from the
   overlay and say so in the log. 0g-harness reads only the knobs it knows
   (`harnessKnobs`, `parseKnobs`), so no overlay value can reach the bearer
   token `Start` mints (`SEAL_BRIDGE_TOKEN`) or any other platform variable.
2. **The inference credential.** The platform supplies it on every render
   from `s.APIKey`, and supplies none when this boot has no key, so a boot
   that switches provider never hands the previous provider's key to the new
   one. 0g-harness keeps the key out of the rendered environment
   (`TestRenderSettings_KeyIsNotInTheRenderedEnv`); `Start` takes it from the
   resolved document (§13 point 3).
3. **A provider block for a route the platform owns.** Endpoint wiring for a
   platform-routed model is written by the platform on every render, so the
   platform's fixes land in the platform's entry; an overlay entry aimed at
   that same route would never receive them. An owner-declared provider of
   the owner's own is legitimate and left alone. 0g-harness writes
   `SEAL_MODEL_BASE_URL` and `SEAL_MODEL_API` from `s.Endpoint` alone, after
   the knobs, and `Start` points the harness at sealed's inference route
   (§12).

#### Where it is called from

- **`manager.StartParams.PreStart`, before EVERY spawn** — the initial Start,
  `manager.Reload`, and each crash-restart attempt. `manager.preStart` is the
  single call site all three paths share, "so none can be added later without
  it" (`internal/manager/manager.go`). A `PreStart` error aborts that start
  exactly like a `Start` error. `main.go` points the hook at
  `renderSettings(ctx, live.get())`, which picks the model key
  (`modelkey.go`), resolves the document with `settings.ResolveForRegistry`
  and calls `adapter.RenderSettings`, so the endpoint, budget and reasoning
  flags come from the live catalog each time.

  It is a hook rather than a field on `RuntimeContext` because that struct is
  captured at the initial Start and replayed verbatim afterwards: anything
  carried in it is frozen for the container's life, and a change applied at
  runtime would be reverted by the next restart (§7). Re-rendering on every
  start also makes the configuration self-repairing: the platform owns those
  bytes, so whatever the agent corrupted is rebuilt instead of leaving the
  agent unable to start.
- **`POST /_seal/settings` (owner).** Owner-signed, and the POST's signature
  is additionally bound to a sha256 of the body — without that the signature
  attests only to who is calling, and anything able to alter the request in
  flight could keep a valid signature while substituting a different document
  (`proxy/settings.go`). `main.go` swaps the in-force document, renders, then
  reloads; **a failed render rolls the swap back**, so a document that cannot
  be rendered never becomes the one the next crash-restart would pick up.
- **`POST $SEAL_SIGN_SOCK/settings` (agent).** Reachable only over the 0600
  in-container unix socket, so no signature is involved — the socket is the
  credential, the same basis on which it already hands out agentSeal
  signatures. Same validation, same render, same reload, but **nothing is
  persisted**: the change lasts this container's lifetime and the owner's
  document comes back on the next restart. That asymmetry is what makes the
  agent's access safe to grant, and it means an agent cannot configure itself
  into a state it will not boot from. On a render error `main.go` immediately
  re-renders the owner's document, so a rejected agent attempt cannot leave
  the framework configured from a half-applied one.

Because two of those three run before the process exists or while it is being
replaced, **do not fail on anything the owner or the agent wrote.** An error
on the PreStart path is not a rejected push, it is an agent that will not
boot — and it keeps not booting, because the document that caused it is the
one attestor stores. 0g-harness takes every malformed overlay value back to
the shipped default and logs it, one policy for out-of-range, wrong-typed, and
not-an-object alike (`harness/settings.go` `parseKnobs`;
`TestRenderSettings_BadOverlayValuesNeverFailTheRender`), and its
`RenderSettings` returns no error at all: the pin is checked by `Start`.
Reserve a hard error for something the *platform* got wrong.

#### Recovering a pin from chain: `framework.LegacySettingsSeeder`

Some agents carry their model pin only in a chain entry outside `Roles()`:
the `persona` seed's `inference` half (§5.4), or, for 0g-harness, a
`settings.yaml` entry holding the pin in DSH's settings-file shape. Bootstrap
hands such an entry to `HandleLegacy` in round C, and the optional
`SeededSettings() (settings.Doc, bool)` is how the adapter gives what it
recovered back to the platform. A container that has taken the entry in at an
earlier boot is not handed it again, or the mint's persona would replace the one the
agent has since; `SeedFromLegacy(role, read)` recovers the pin alone there. `main.go`
consults `SeededSettings` **only** when the
stored document names no model, so a real owner document always outranks a
recovered one, and persists the result through `report.SeedSettings`
(`startAgent`, the owner-settings step).

The timing is the whole point. The uploader rebuilds the chain entry list from
`Roles()` and commits it wholesale, so the first commit drops the undeclared
entry. If the pin has not been read out and persisted by then it is gone —
and 0g-harness's `Start` refuses to run without one
(`TestStart_WithoutAPinFails`).

`report.SeedSettings` is signed with the agentSeal, not the owner key, because
no owner is present at boot. attestor therefore treats it as strictly weaker
than an owner write: **seed only**, rejected on a row that already has
settings (`POST /settings/seed`). The container may recover a lost document;
it must never be able to change one the owner authored. The call is
best-effort — a failure is logged, the agent runs on the recovered pin either
way, and the next boot retries.

0g-harness ranks its two sources: the `settings.yaml` entry outranks the
mint seed whichever order round C visits them, because the seed is frozen at
mint and the entry holds any later pin (`harness/settings.go`
`stashSeededPin`). Implement the interface if your framework's agents can
carry a pin on chain outside the settings document.

### 5.6 Process lifecycle: `Start`, `Stop`, `Liveness`, `Readiness`, `MonitorExit`

`Start(ctx, rt RuntimeContext) (StartResult, error)` spawns your
framework from previously-Restored state and returns
`StartResult{Upstream, PID}` where `Upstream` is a plain-HTTP localhost
URL (0g-harness: `http://127.0.0.1:8794`) the proxy will forward to.
Contract points:

- **Return only when the upstream is actually accepting connections**
  (poll the port, bound by a timeout — 0g-harness allows 180s,
  `startTimeout`, because its first boot composes the whole plugin tree
  and the first model resolution). An error from the *first* Start is
  treated as a fatal config problem: no retries. Under `LayeredRuntime`, a
  first Start whose error wraps `framework.ErrHarnessDidNotStart` makes the
  boot mark that package as failed and start the next version
  (`startFirst` in `layered.go`; LAYERS.md §5.3).
- Start is also called on every supervisor **restart** and on
  `manager.Reload`, with the same `RuntimeContext` replayed. Keep a
  "first start" flag if expensive/one-time work (installs, token
  generation) must not repeat, and never clobber agent self-modifications
  on restart — the platform principle is that sealed keeps the agent
  alive but does not interfere with what the agent did to itself.
  0g-harness keeps `initialized`: a restart reuses its tokens and never
  rewrites agent state.
- Framework credentials (the chat bearer token) stay **private to the
  adapter** — surface them only via `AuthResponse`.

`Stop(ctx, gracefulTimeout)`: signal the process (0g-harness sends SIGINT),
wait up to the timeout, SIGKILL. Also sweep any orphan children your
framework may have fork-exec'd (a leftover child holding the upstream port
makes the next Start fail).

`Liveness` / `Readiness`: cheap probes, called every 5s by the manager.
Liveness failure triggers the restart sequence (backoff 1s→60s, default 5
attempts, then `PhaseFailed` + an error report to attestor). Readiness
gates 503s on `/hello` and the proxy; it may be the same check as Liveness
if your framework has no warm-up phase. 0g-harness's Liveness dials its
port, and its Readiness asks its loopback `/healthz`, because the first
composition and model resolution can lag the port being open.

`MonitorExit`: see §2.2.

### 5.7 Owner auth: `AuthResponse`

`proxy` handles the whole `/_seal/auth` verification (owner signs
`0GSealAuth:0x<sealId>:<ts>:<audience>` with EIP-191, the audience being the
agent's own public URL; proxy checks the recovered address against the
on-chain owner, or the holder of a delegation record listing `session`
(`ARCHITECTURE.md` §7), ±300s window) and only then calls
`AuthResponse(ctx)`. You return a JSON-encodable payload granting the
verified owner control-plane access — 0g-harness returns `{"token": …}`,
the owner's bearer token, which the proxy swaps for the harness's own on
its `bearer` routes (`BearerTranslator`). Return an error if Start hasn't
provisioned credentials yet (proxy turns it into a 503). Never do your own
auth here; the caller has already done it.

## 6. Lifecycle timeline (when each method fires)

```
boot (Phase 3 of main.go):
  Roles()                              enumerate + de-dup check (dup role ⇒ hard fail)
  round A  per declared role on chain:
    (KeepsUncommitted(role) and the chain is at a version this container has
     read or handed in, or the disk is what the chain has ⇒ the disk stays,
     and the watcher commits what differs; otherwise:)
    Restore(role, chainPlaintext)
    RestoreEntry(role, path, pt)…      manifest children, downloaded by sealed
    SeedChainSnapshot(sha256(stripped plaintext))
  round B  per declared role NOT on chain:
    Restore(role, nil)                 land Defaults
    SeedChainSnapshot(sha256(Defaults(role)))
  round C  convertRetiredFramework     LEGACY(framework-migration), §3
           per chain entry NOT in Roles(), in a container without a record of
           its own (its first boot):
    HandleLegacy(role, plaintext)
           in a later one, when the settings document names no model:
    SeedFromLegacy(role, read)
  owner settings:
    settings.Parse(/provision blob)    the document attestor stored
    SeededSettings()                   optional; only if the document names no
                                       model — a pin recovered from chain, which
                                       main.go persists via report.SeedSettings
                                       BEFORE the first commit drops the entry
  seed #1: EvolutionFor(role) ∀ roles  → currentSnapshot (pre-Start)
  manager.Start:
    PreStart → RenderSettings(settings.ResolveForRegistry(ctx, doc, credential, registry))
    Start(ctx, RuntimeContext)         spawn; return once upstream listens
    MonitorExit(cb)                    arm death watcher
    Liveness(ctx) every 5s             probe loop begins
  Prepared(ctx)                        optional; returns once the framework takes messages
    without it: sleep 5s, then
    seed #2: EvolutionFor(role) ∀ roles → currentSnapshot (post-settle baseline)

steady state:
  every 30s   watcher: EvolutionFor(role) ∀ roles; drift ⇒ OnDrift
  on drift    handleDrift:
                uploader.Apply: Defaults()/LoadEntry() as needed → one chain.Update
  on death    MonitorExit fires: non-nil err ⇒ restart (Stop+Start w/ backoff);
              nil ⇒ wait for Liveness verdict
  every spawn manager.preStart → RenderSettings  (initial, Reload, crash-restart;
              settings.Resolve re-runs, so endpoint/budget/reasoning flags come
              from the live catalog each time)
  on POST /_seal/settings (owner-signed, body-bound)
              swap document → RenderSettings → manager.Reload
              (render fails ⇒ swap rolled back, nothing persisted)
  on POST $SEAL_SIGN_SOCK/settings (agent)
              RenderSettings → manager.Reload; NOT persisted — the owner's
              document returns on the next restart
  on /_seal/auth (verified)  AuthResponse(ctx)
```

`Prepared` (`framework.Preparer`) is asked until it returns nil; the agent is
reported as running only then. `ErrNoReadySignal` says that this version of the
framework has no such signal. Then, and for an adapter without `Prepared`,
`settleDelay` in `main.go` (5 seconds from the first question) stands in for it, and
the roles are read once more after it, so that `/hello` shows what the framework
wrote at its start.

## 7. `RuntimeContext`: what sealed hands your `Start`

| Field | Contents | Notes |
|---|---|---|
| `PublicURL` | `http://8080-<sandboxId>.<proxyDomain>` | empty in local dev; surface it to the agent (env / file / config) so it knows its own address |
| `SealSignSock` | `/run/seal-sign.sock` | the agent-only sign endpoint (§8); tell your agent where it is |
| `AgentSeal` | 0x address derived from `agent_seal_priv` | the agent's TEE identity address |
| `AgentID`, `Owner`, `ChainRPC`, `ContractAddr`, `ChainID`, `AttestorURL` | chain bootstrap outputs | public on-chain facts, not secrets; inject into the agent's context so it can reason about its own identity |
| `VerifiedFeedbackAddr` | VerifiedFeedbackRegistry proxy from `VERIFIED_FEEDBACK_ADDR`; empty when that is unset, malformed or zero, or its `getIdentityRegistry()` is not `AGENTIC_ID_ADDR` | the serve-proof validator (EIP-191 version `0x00`). sealed signs with it itself — the adapter need not act on it; empty ⇒ no `X-Agent-Proof` on any route |
| `SealedVersion` | sealed binary git hash | for proof/metadata surfaces |
| `FrameworkHash` | `"0x"+sha256` of the sealed image | the AgenticID Framework code hash signed into serve-proofs |
| `CredProxy`, `CredHTTPSProxy`, `CredCAFile`, `CredCABundle`, `CredSock`, `CredRevealSock`, `CredGitConfig` | the owner-credential proxy, its sockets and git's credential-helper config ([CREDENTIALS.md](CREDENTIALS.md)); all empty when it is off | append `rt.CredentialEnv()` to the framework's environment, and pass `CredSock` / `CredRevealSock` into the `platform.RuntimeSnapshot` so the agent is told how to use its credentials |
| `CredHold` | nil when the proxy is off | `CredHold(name, baseURL, headers, value)` has sealed hold a value the framework would otherwise receive (its inference key): the framework gets a placeholder and `baseURL` through the proxy. 0g-harness uses it for the model key (`holdInferenceKey`) |

**What is deliberately NOT here: configuration.** `RuntimeContext` is captured
at the initial Start and replayed verbatim on every restart, so anything
carried in it would be frozen for the container's life and a change applied
at runtime would be reverted by the next restart. The owner's document
reaches your adapter through `RenderSettings`, re-rendered before every spawn
(§5.5).

Four fields are not for adapters: `Provider`, `Model` and `ZGComputeRouted`
are declared and never populated, and `APIKey` carries the key handed over at
create/reset (LEGACY(model-key)). Take the credential and the pin from
`settings.Resolved` (0g-harness: `bridgeEnv.apiKey`, `harness/spawn.go`).

What to *do* with the rest is adapter policy. 0g-harness builds a
`platform.RuntimeSnapshot` from it, assembles the agent doc
(`platform.AssembleAgentDoc`) and puts it into the model's system prompt
(§12), and passes the harness process a whitelisted environment, never the
inherited one (`environ()`: among others `AGENT_PUBLIC_URL`,
`SEAL_SIGN_SOCK`, `AGENT_SEAL`, `SEAL_OWNER`, then `rt.CredentialEnv()`).
Whatever channel you choose, remember §5.3: nothing platform-authored may
reach a tracked role's plaintext.

## 8. What sealed runs around your process

You get these for free; design your framework's surface assuming them:

- **`:8080` signed reverse proxy** — responses on the signed routes (the
  runtime's own endpoints such as `/hello`, and the agent-registered `/api/*`
  services) carry an `X-Agent-Proof` header: a signature by
  `agent_seal_priv` under EIP-191 version `0x00`, bound to the
  VerifiedFeedbackRegistry (`VERIFIED_FEEDBACK_ADDR`), over a ServeProof.
  Your framework-declared routes (chat/UI), health/log endpoints and
  WebSocket upgrades stay unsigned. The envelope is flat: `agent_id`,
  `submitter`, `timestamp`, `deadline`, `task_hash`, a `data_hashes` list
  of on-chain storage roots, `framework_hash`, and a diagnostics-only
  `validator`. It carries no `content_hash`, which stays internal to drift
  detection. Without a usable `VERIFIED_FEEDBACK_ADDR` (set, and anchored to
  `AGENTIC_ID_ADDR` on chain) no header is emitted. Your
  upstream serves plain HTTP on localhost.
- **`GET /hello`** — signed self-introduction: agent identity, current
  `data_hashes`, `public_url`, and the service list, each entry with its
  `kind`: `runtime` (`/hello`), `agent` (an agent interface: a backend the
  agent runs on loopback and registers via `POST $SEAL_SIGN_SOCK/services`,
  not a per-framework manifest file) or `hosted` (a hosted program, with the
  `version` it runs and its `release` audit path; MCP_SERVICES.md). sealed
  keeps the agent interfaces across restarts of the container, bound to the
  owner and the seal, and runs the backend of one registered with a `start`
  command itself, as the agent user, starting it again whenever it exits:
  with `PATH`, `HOME`, the credential proxy's settings, `AGENT_PUBLIC_URL`,
  `SEAL_SIGN_SOCK` and `AGENT_SEAL` (not the framework's own variables), in a
  process group of its own that sealed kills when the entry is removed or
  changed. One backend address has one start command; `GET /services`
  reports each such backend's state, starts, last exit and last output.
- **`POST /_seal/auth`** — the owner-auth flow of §5.7.
- **`unix:///run/seal-sign.sock`** — `POST /sign/personal_sign`,
  `/sign/typed_data`, `/sign/transaction`; container-local only. This is
  how the agent signs as its AgentSeal identity without ever holding the
  key. The socket enforces one invariant itself: it signs only
  `0x19 0x45` personal messages, `0x19 0x01` EIP-712 digests and
  transactions it builds from fields, and never a raw hash or EIP-191
  version `0x00` data (the serve-proof's domain; see
  [TRUST_MODEL.md](TRUST_MODEL.md)). Beyond that, *refusal policy lives
  in the agent's doctrine* (see [AGENT_DOCTRINE.md](AGENT_DOCTRINE.md)),
  which the agent doc carries into the model's system prompt (§12), so
  externally-prompted sign requests get refused. If your adapter
  bridges the socket into an agent tool (as 0g-harness's `seal-tools` does with
  the runtime's MCP tools), it must forward only to these endpoints and must **never** add a
  raw-hash or `0x00` signing path. Either one would let the agent forge
  serve-proofs.
- **`/log`, `/log.html`, `/log/agent`(`.html`)** — live bootstrap and
  subprocess logs. Pipe your framework's stdout/stderr to a file
  (`framework.OpenLog`) and implement `framework.SubprocessLogProvider` to
  light up the subprocess page.

## 9. Invariant checklist (a.k.a. how not to phantom-drift)

Every one of these has caused a real bug; the watcher turns any violation
into either an infinite re-upload loop or silent identity divergence.

- [ ] `EvolutionFor` is byte-deterministic for identical state.
- [ ] `Restore(x)` then `EvolutionFor` == `x` (leaf) / `StripStoragePtrs(x)` (manifest).
- [ ] `Restore(role, nil)` then `EvolutionFor` == `Defaults(role)`.
- [ ] `Defaults(role)` is byte-stable across releases of your adapter.
- [ ] Manifest output is empty-ptr, entries sorted by path, dir entries via deterministic tar.gz.
- [ ] `LoadEntry` bytes hash to the `content_hash` `EvolutionFor` declared.
- [ ] Nothing the platform authors lands in a tracked role (§13 point 2); where it must, it is marker-wrapped and stripped before hashing.
- [ ] Any tracked role whose plaintext is a key-filtered file uses a key allowlist, not a denylist.
- [ ] No role is declared for your framework's config file, and nothing `RenderSettings` writes is inside a tracked path.
- [ ] `RenderSettings` is idempotent — the same `Resolved` rendered twice yields byte-identical output, including on a catalog-outage boot.
- [ ] `RenderSettings` merges the owner's overlay (`s.Others`) FIRST and writes platform-owned keys over it; no platform value is defended by an exclusion list.
- [ ] `RenderSettings` never returns an error for anything the owner or the agent wrote — it runs before every spawn, so an error there is an agent that will not boot.
- [ ] A platform key is written only when the platform knows it: `Effort()`'s three outcomes stay three, and `RequestMaxTokens() == 0` means write nothing rather than write a guess. The per-request output budget is `RequestMaxTokens()`, never the raw catalog value — and a file edited in place drops a budget written for a different model.
- [ ] A per-boot credential, and any provider block the platform owns, cannot be supplied through the overlay.
- [ ] `Start` takes the pin from what `RenderSettings` stashed, never by re-parsing a file it wrote.
- [ ] Restore calls commute across roles and are idempotent per role.
- [ ] `HandleLegacy` is idempotent and never errors on unknown roles.
- [ ] `Start` returns only after upstream accepts connections; restart never redoes first-boot work or clobbers agent self-modifications.
- [ ] `Stop` leaves no orphan holding the upstream port.
- [ ] `MonitorExit` fires exactly once per spawned process; exit-0 is not treated as a crash by your code (the manager handles it).
- [ ] `FrameworkFacts()` returns a non-empty `Tracked` set — the agent is told where its durable state persists (§11 step 10).

## 10. Testing your adapter

Run the shared conformance suite —
`internal/framework/conformance` — from your adapter package's tests. It
executes the §9 invariants (role sanity, Defaults round-trip, fixture
round-trip + determinism + LoadEntry hash agreement, Restore
commutativity, unknown-role error contract, FrameworkFacts non-empty)
against your real implementation. 0g-harness runs it from
`harness/conformance_test.go`:

```go
func TestConformance(t *testing.T) {
    conformance.Run(t, conformance.Config{
        New: func(t *testing.T) framework.Framework {
            dshHome = t.TempDir()           // redirect disk roots
            return New()
        },
        Fixtures: []conformance.Fixture{ /* per-role sample content */ },
    })
}
```

Treat a red conformance test as a production incident you got for free.
The suite needs no framework installed, which is what lets an adapter's
state half be finished and verified before its process half exists (§13
point 5).

One rule the fixtures must follow:

- **Fixtures must be canonical bytes.** Leaf fixtures are compared
  byte-identically against `EvolutionFor` output, so write them in your
  adapter's canonical encoding (compact JSON, sorted keys).

**The conformance suite does not cover `RenderSettings`** — it exercises the
role pipeline only, which is a pure function of disk state, while a render
depends on the live router catalog. Test it yourself, and test it against a
real outage rather than a stub return: 0g-harness's tests point the catalog
at a server that fails (`deadCatalog`, through
`inference.SetCatalogURLForTest`) so `settings.Resolve` produces the genuine
outage shape — heuristic facts, `CatalogSourced=false`, an undecided
`Effort()` — because a defect there lives in the seam between the two, not
in either half (`harness/settings_test.go`:
`TestRenderSettings_EffortHandlesAllThreeOutcomes`,
`TestRenderSettings_HeuristicBudgetIsNotPassedToTheBridge`).

Beyond conformance, add adapter-specific tests for: persona ingestion
(`harness/persona_test.go`); render idempotence; the overlay rules — a
platform key survives an overlay that contradicts it, and a malformed
overlay never fails the render (`harness/settings_test.go`); for a render
that edits a file in place, that a key the owner REMOVES from the document
leaves the file while an agent's later edit of that same key does not; and,
if your adapter injects into a tracked file, the injection-strip round-trip
(inject, then assert `EvolutionFor` and `LoadEntry` outputs unchanged — see
`platform/markers_test.go`).

Wire your adapter into the real loop locally by running sealed without
`ATTESTOR_URL` (it serves `/healthz` + `/log` and skips
provision/bootstrap) or against the 0G testnet with a dev sandbox — see
[ARCHITECTURE.md](ARCHITECTURE.md) §8 for the env surface.

## 11. Porting checklist

1. Implement `framework.Framework` + `MonitorExit` in
   `internal/framework/<yourfw>/`, and construct it in `main.go` in place
   of `harness.New()`: sealed builds one adapter. Use
   `internal/framework/harness/` as the template.
2. Declare your role set; decide Leaf vs DirectoryManifest per role.
   **Do not declare one for your config file** (§3) — that file is an
   output of step 4, not agent state.
3. Implement `HandleLegacy["persona"]` — the mandatory protocol seed
   translation of the `system_prompt` half (§5.4). Do not persist the
   seed's `inference` half; hand it to the platform through
   `framework.LegacySettingsSeeder`, as 0g-harness does.
4. Implement `RenderSettings` (§5.5): place `settings.Resolved` where your
   framework reads it, idempotently, owner overlay first and platform keys
   over it. Keep per-boot credentials and platform-owned provider blocks out
   of the overlay, gate every platform key on the platform actually knowing
   the value, and never return an error for owner- or agent-authored input.
   If your framework's agents can carry a pin on chain outside the settings
   document, also implement `framework.LegacySettingsSeeder` so the pin is
   recovered before the first commit drops the entry.
5. Implement the optional capability interfaces that apply (§2.2), with
   compile-time assertions.
6. Run the conformance suite (§10) with fixtures for every role; add the
   render tests conformance does not cover (idempotence, catalog outage,
   overlay ordering), plus the persona-ingestion tests.
7. The image (`images/harness/Dockerfile`) creates the `agent` user
   (`useradd --system --no-create-home --home-dir /home/agent --shell
   /usr/sbin/nologin agent`; over a base that already has the user, point
   that account's home at `/home/agent` with `usermod` instead, which tools
   that read the home from the account database rather than `HOME` — ssh,
   git over ssh — rely on, and sealed logs a mismatch at boot; sealed
   creates `/home/agent` itself), and sealed runs as root; your `Start` must
   spawn through `privsep.AgentCommand` (which applies `privsep.Drop`).
   Without a usable `agent` account — missing, or mapped to uid or gid 0 —
   or with a root home sealed cannot make root-only, or an agent home it
   cannot create, sealed refuses to provision (`privsep.Required`, whose
   error names the cause and the fix) and no deploy on that image ever comes
   online (it shows as `offline`) — by design: the trust registry lists the
   hash, not the build. The image must also keep its toolchain root-owned:
   every command sealed resolves by name — as root through `RootCommand`
   (`0g-storage-client`) and as the agent through `AgentCommand` and `Sweep`
   (your framework CLI, node, pkill) — must sit in a PATH directory whose
   whole resolved path is owned by root and writable by nobody else, and the
   binary itself must be root-owned. Release tarballs restore their build
   uid when extracted as root, so `images/harness/Dockerfile` extracts node
   with `tar --no-same-owner`, then fails the build if a needed command does
   not qualify (see QUIRKS.md). Otherwise `Start` fails with
   `not found in a root-only PATH directory`, `Sweep` degrades to a log
   line, and the boot log lists the PATH entries rejected
   (`privsep: PATH entry not used ...`). The agent process is untrusted
   input to everything your adapter does as root, so the adapter contract
   adds:
   - **Never hand over `$HOME`; link your tree into the agent's home.**
     The agent has its own home, `/home/agent`, which is `HOME` for
     everything it runs and the default working directory of
     `AgentCommand` (a spawn may set another directory the agent owns as
     `Dir`, as 0g-harness does with its framework tree);
     `/root` stays `root:root 0711`. Call `privsep.OwnTree` on your
     framework trees only (it refuses `/`, root's home, any ancestor of a
     PATH directory or sealed's executable, and anything inside sealed's
     state directory or the package directory of a binary sealed runs),
     then `privsep.LinkAgentHome(".<framework>", <your tree>)` so the
     `~/...` paths your `FrameworkFacts` tell the agent still name that
     tree, and declare every tree you hand over in your `New`
     (`privsep.DeclareTree`): at boot, sealed moves out of `/root` anything
     another uid could have changed there (by owner, mode or POSIX ACL),
     except the declared trees (an entry your framework expects inside a
     declared tree can be moved there instead, `privsep.DeclareRelocation`);
     a directory between `/root` and a tree you declare deeper inside it
     stays, but is made root's. Put
     `HOME=` + `privsep.AgentHome()` in your spawn environment, and name
     the tree there too, through whatever variables your framework takes
     its home or state directory from (`DSH_HOME` for 0g-harness), set to
     absolute paths under `/root`, so no path your framework derives runs
     through `HOME`; check that for every version you list, and check the
     framework's plugins too, which may take a default location from `HOME`
     whatever these variables say: pin such a location in the rendered
     config where it has a key, and tell the agent where it has none. Pin a
     path in the rendered config only when no variable reaches it: a config
     key can mean more than the one path. The link is the agent's
     convenience, and a framework that reached its state only through it
     would follow wherever the agent pointed it. sealed's own code keeps
     using the absolute paths and never resolves the link.
   - **Spawn with `AgentCommand`; root execs only through `RootCommand`,
     and never a framework CLI.** A CLI that reads agent-writable state
     (a config validator, an import probe) runs as the agent, from a
     context with a deadline, through `privsep.BoundedOutput`; a version
     probe is a static read; only toolchain commands that must write
     root-owned prefixes run as root, through `RootCommand`, and their
     environment must keep them out of your framework tree; what you
     append to a root command's environment is a fixed value naming no
     agent-writable path, and its working directory is set only through
     `privsep.RootDir`, which refuses a directory that is not root-only.
     Do not build or alter a command's identity outside privsep:
     no `exec.Cmd`, `SysProcAttr` or `Credential` value, no reference to a
     command's `SysProcAttr` or `Credential`, no assignment to its `Path`,
     `Args` or `ExtraFiles`, no pointer to any of these or to its `Env` or
     `Dir`, no copy of its `Args`, `Env` or `ExtraFiles` slice (which
     shares the command's array), and no `unsafe` or `reflect` (beyond
     `reflect.DeepEqual`) to reach them another way. Hand a command only
     to the module's own code that takes it as a command — never to a
     function outside the module (a reflection-based decoder such as
     `json.Unmarshal` sets its fields), an interface or a function value.
     The structural tests check all of this by type: every package is
     type-checked against `os/exec`, so a field is a command's wherever the
     command came from and whatever the file imports
     (`rootside_types_test.go`; `TestRootSideGuardFlagsEveryForbiddenShape`
     runs the rules over planted code).
   - **All framework-tree file access goes through the privsep fs
     helpers** (`ReadFile`, `ReadDir`, `Lstat`, `Open`, `WriteFile`,
     `WriteFileFrom`, `MkdirAll`, `EnsureDir`, `Remove`, `RemoveAll`,
     `Rename`); skip entries `privsep.Refused` reports (a link, a special
     file, a foreign hard link — for a leaf role, read that as absent).
     Build manifest entries with `manifest.DirEntryOf` and
     `manifest.FileEntryOf`: they apply those rules and hold an entry over
     its size limit (`manifest.Held`), so that entry keeps its committed
     version while the rest of the role keeps committing; in a leaf role,
     return `privsep.ErrTooLarge` as an error so the role keeps its
     committed version. A read refused with `privsep.ErrBusy` (the file's
     owner holds a lease on it) is never an absent file: return it as an
     error too, and the role is skipped for that pass (at boot it keeps its
     committed version). Create the role directories `Restore` and
     `RestoreEntry` write into with `privsep.EnsureDir(<your tree>, dir)`,
     which replaces a link or file the agent left where one belongs
     instead of failing the boot. Run every entry name you emit through
     `manifest.Carries` and check entry paths you are given with
     `manifest.ValidEntryPath`.
     sealed's own bookkeeping goes in `framework.StateDir` (`StatePath`,
     `ReadState`/`WriteState`), logs via `framework.OpenLog`. The
     structural tests in `internal/framework/rootside_guard_test.go` fail
     on a direct path-based use of `os`, `syscall`/`unix` (every function
     of theirs with a string parameter, bar a short list, and the raw
     syscall entry points), `filepath` walks, `os/exec` functions (or
     `golang.org/x/sys/execabs`, `net/http/cgi` or `plugin.Open`), the
     command-field uses above, unix-socket listens or `net/http` file
     servers outside
     `internal/privsep` — except the call sites listed in
     `allowedDirectCalls`, each counted and each with the reason its path
     is root-only — and pin which functions may call `RootCommand` (with
     which binaries), which must start their process through
     `AgentCommand`, which must link their tree, and that every tree
     handed over is declared: a new spawn, toolchain call or exception is
     added there, with its reason.
   - **`Stop` calls `privsep.Sweep(<pattern>)` on every path**, which
     SIGKILLs leftovers of your framework process as the agent user (so it
     cannot reach root's processes). The pattern is matched by `pkill -f`
     against the command line your process actually has: an interpreter
     script runs as `<interpreter> <resolved script path> ...`, and a
     framework may retitle itself. 0g-harness sweeps by its package's entry
     script path. Do not end every agent process: backends the agent
     registered over the sign socket outlive a framework restart.
8. attestor: `ATTESTOR_FRAMEWORKS` (`name[:image]`, `attestor/.env.example`)
   names the framework the attestor serves and its image; every deploy
   records its first entry on the deployment row, and `GET /config`
   advertises it. A name missing from `KNOWN_FRAMEWORKS`
   (`attestor/crates/shared/src/config.rs`) is logged as an error at
   startup. To the attestor the name is an opaque string; nothing in the
   iData selects it.
9. Make the sign-refusal doctrine (see [AGENT_DOCTRINE.md](AGENT_DOCTRINE.md))
   reach the model so the sign socket isn't an open signer for
   prompt-injected requests. It is part of the shared `platform.Build`
   content, so this is one delivery path: the agent doc in the framework's
   authoritative instruction channel (§12).
10. Fill in your framework's OWN facts via the required `FrameworkFacts()`
    method — VALUES, not prose. `platform.RenderFrameworkFacts` owns every
    sentence of platform mechanics (sealing, gas, the size limit, the
    version list, the config allowlist) and renders them identically for
    every framework; you return a `platform.FrameworkFacts` struct filling
    only what differs by framework: `Home`, `Tracked`/`Untracked` paths
    (each with a note), `DurableHints`, `Notes` (working rules that are not
    about tracking — how your framework resolves `~`, where it will or will
    not pick a file up; rendered as a list of their own, so they do not read
    as untracked paths), and — only if one of your TRACKED roles
    is a key-filtered file — `ConfigFile` + `ConfigKeys`, which render the
    "considers only these top-level keys" paragraph. 0g-harness leaves that
    pair empty: it renders no file, and its `Untracked` note says the model
    and route are not a file in its home at all (`harness/platformtext.go`).
    `platform.AssembleAgentDoc(pc, facts)` splices the platform halves with
    your rendered facts into one agent doc. conformance's
    `FrameworkFactsNonEmpty` fails the build if you leave it empty. This is
    skip-proof by construction: the platform-mechanics prose isn't yours to
    write, so you can neither restate a mechanism wrong nor silently omit
    one, and the agent is never left without an account of where its durable
    state persists. The rendered template with `()` blanks is
    [AGENT_BIBLE.md](AGENT_BIBLE.md).
11. **SECURITY — audit any control/management UI before declaring a route
    for it.** `FrameworkRoutes` decides what the sealed proxy exposes to a
    token-bearing owner. Declare ONLY constrained, semantically-narrow
    surfaces (a chat API is the safe default — it can't shell or read
    files). Do NOT declare a route for the framework's web dashboard /
    control UI until you have audited every endpoint reachable under it:
    these UIs are built for a *trusted local single user* and almost
    always embed a web terminal (shell), a file browser, and/or code
    execution. Proxied to a remote owner, that is a backdoor around the
    entire TEE-isolation + serve-proof model — the owner could open a
    shell, read secrets (`.env`, config api_key), probe the sealed process
    (`/proc/1`), and put agentSeal material at risk (TRUST_MODEL's "owner
    cannot forge serve-proofs offline" rests on the owner NOT having this
    access). Rule: **constrained interfaces exposed by default; a full
    framework UI only after a per-endpoint audit proves no shell / file /
    exec is reachable through it.** When in doubt, don't declare the route
    — an undeclared prefix 404s at the proxy. A route can also list its
    exact endpoints (`Route.Endpoints`: method and path, `{id}` matching one
    segment); the proxy then forwards only those, 404 for an unlisted path
    and 405 for an unlisted method. DSH ships a full dashboard (`apps/web`)
    with a file browser and a settings page that can disable any
    composition plugin from the UI, bypassing the agent entirely; no route
    is declared for it, and 0g-harness lists the endpoints of its protocol
    v1 on every route it declares (§14).

## 12. Platform text and the instruction channel

The agent doc (`platform.AssembleAgentDoc(platform.Build(...),
FrameworkFacts())`) is what the model is told about its identity, the
doctrine and its environment. Two rules decide whether the model believes it:

- **The authorship split.** Platform text (`platform.Build`,
  `platform.RenderFrameworkFacts`) speaks only about doctrine and platform
  mechanics; every fact about the framework — paths, upgrade commands,
  config semantics, tool names, injected file names — is the adapter's,
  through `FrameworkFacts` (§11 step 10). A framework noun in platform text
  tells an agent something false about its own runtime, and a safety-tuned
  model reads a false account of its own runtime as prompt injection
  (`platform/context_test.go`, `TestBuild_NoFrameworkNouns`).
- **The authoritative channel.** Deliver the doc through the framework's
  authoritative instruction channel — the system prompt — not through a
  memory or context file the framework treats as advisory: a model handed
  its identity through a memory channel can disclaim it. Verify on a live
  boot that the model adopts the identity; do not assume the injection
  binds. A second, un-deletable channel can be added as a belt, never in
  place of the authoritative one.

0g-harness: when sealed knows the model's endpoint (a platform-routed model,
or a native provider's official endpoint — `modelEndpoint`), the harness
calls the model through sealed's inference route (`internal/inferproxy`),
which carries the agent doc at the end of the system prompt of every
request, so the harness's code cannot leave it out
(`SEAL_AGENT_DOC_ROUTE=inference`). For a provider sealed knows no endpoint
of, `Start` writes the doc to `/run/seal-agentdoc.md` (`agentDocPath`),
outside the framework home, and the harness puts it into its system prompt
itself (`SEAL_AGENT_DOC`). Either way nothing platform-authored sits in a
tracked role (§13 point 2).

## 13. Porting rules

Rules that hold for any adapter; 0g-harness follows each.

1. **Track the framework's durable state, not its activity.** Find where
   the framework itself separates durable state from per-session state,
   and track the durable half only. 0g-harness tracks the persona, the
   skills and the memory; its conversation logs (`conversationPath`,
   append-only, growing every turn) are untracked, and what one session
   should know in another belongs in memory (`harness/paths.go`,
   `harness/platformtext.go`).
2. **Keep platform-authored bytes out of every tracked role.** Deliver the
   agent doc through a channel outside tracked files (§12): no markers and
   no stripping are needed, and nothing per-sandbox can leak into the
   on-chain identity. 0g-harness's `APPEND_SYSTEM.md` holds the owner's persona bytes
   alone; the harness fills its persona slot from the file
   `SEAL_PERSONA_PATH` names. Only where a framework can take the doc from a
   tracked file alone, wrap it with `platform.UpsertMarkedSection` and strip
   it with `platform.StripInjected` before hashing (a byte-exact round trip,
   `platform/markers_test.go`).
3. **Keep the inference key out of the framework.** The key comes from
   `settings.Resolved.APIKey`, never from `RuntimeContext`. When sealed knows
   the model's endpoint, 0g-harness never hands the key over: the credential
   proxy fills it in on the endpoint's host (`holdInferenceKey`,
   `RuntimeContext.CredHold`) or sealed's inference route sets it, and the
   harness gets a placeholder (`routedKeyPlaceholder`). Only for a provider
   sealed knows no endpoint of does the harness receive the key, in its
   environment (`SEAL_MODEL_API_KEY`). The key is never in the rendered
   settings environment (`TestRenderSettings_KeyIsNotInTheRenderedEnv`).
4. **Pin what you run, and check the pin where it is built.** 0g-harness
   runs only from an official version package that sealed installs by hash
   from the trust registry's harness list (`LayeredRuntime`, LAYERS.md §5);
   the package's `npm-shrinkwrap.json` locks the DSH packages under it, so
   one harness version names one dependency tree; and the package build in
   `images/harness/Dockerfile` fails unless the installed 0g-harness version
   is the last entry of `supportedVersions` in `whitelist.go`. Verify what is
   inside the artifact you pin, not only its name.
5. **The state half can be finished before the process half.** Roles,
   canonicalization, `Defaults` and `FrameworkFacts` are pure functions of
   disk state, so the conformance suite (§10) verifies them with the
   framework not installed at all (`harness/conformance_test.go`). Land them
   first, and the process half is reviewable on its own.
6. **Run the framework process on its real packages before shipping it.**
   Module-shape mistakes (default-importing a named-only module, mounting
   both a provider and the base class it already registers) surface only at
   boot, as a container that never listens. 0g-harness's end-to-end tests
   run its real process on its locked dependency tree.

## 14. The reference adapter: 0g-harness

0g-harness (`internal/framework/harness/`;
[0g-harness](https://github.com/0gfoundation/0g-harness)) is composed from
DeepSeek Harness (DSH, `@deepseek-ai/dsh`) plugin packages: every capability
— model, tools, skills, sessions, storage, the system prompt itself — is an
independently versioned, independently swappable plugin package (~50 of
them). There is no single "the framework's config file"; the composition
itself (which plugins, in what order, with what config) is platform
structure: it lives in the 0g-harness package (`src/composition.mjs`), which
sealed installs by hash (the image ships none), so the composition rides the
package hash and an agent editing its home cannot change what mounts next
boot. Composition and capability tiers:
[`internal/framework/harness/README.md`](internal/framework/harness/README.md).

**Roles** (`Roles()` in `harness/harness.go`). `$DSH_HOME` is `/root/.dsh`
(`dshHome`), handed to the agent user and linked into its home as `~/.dsh`.

| Role | Shape | On disk | What it holds |
|---|---|---|---|
| `APPEND_SYSTEM.md` | Leaf | `$DSH_HOME/APPEND_SYSTEM.md` | the owner persona, verbatim bytes. DSH has no file-based "append to my system prompt" convention, and its own `persona` concept is a config value inside the composition, which is platform structure; so these bytes reach the model through the harness's own code — the persona slot it fills at boot from the file `SEAL_PERSONA_PATH` names — never through a file DSH itself reads |
| `skills/` | DirectoryManifest | `$DSH_HOME/skills/` | DSH's rank-400 ("user-dsh") skill discovery root (`docs/subsystems/skills.md`): directory bundles (`<name>/SKILL.md`) and flat files (`<name>.md`), both tracked; the local skill provider's reserved child (`.system`) is excluded (`harness/skills.go`) |
| `memory/` | DirectoryManifest | `$DSH_HOME/memory/` | the agent's private long-term memory, used only in the owner's own sessions and tasks: one `<name>.md` per memory directly in the directory, plus the `MEMORY.md` index, one file entry each. Subdirectories, dotfiles, links and empty files are not tracked (`harness/memory.go`) |
| `memory-public/` | DirectoryManifest | `$DSH_HOME/memory-public/` | the agent's public long-term memory, the same shape: knowledge that may also be used outside the owner's sessions. The harness writes it only on the owner's explicit request |

- `Defaults` is `nil` for `APPEND_SYSTEM.md` and the empty manifest for the
  three directory roles. An agent with no `memory/` entry on chain restores
  the empty default in round B, which equals the empty directory's
  evolution, so nothing is committed until the agent writes a memory.
- `KeepsUncommitted` names all four roles: they are the agent's own writing.
- DSH has no memory of its own; the harness keeps the memories, or above a
  size their index, in the model's context through its own system-prompt
  section, read at every model step (0g-harness `src/memory.mjs`). Each
  memory in either role names the owner who confirmed it (`trusted_by`); the
  harness trusts it only while that is the current owner, which sealed passes
  as `SEAL_OWNER`, so a transfer turns the previous owner's memories into
  reference without rewriting them. That trust is the harness's business: to
  sealed both roles are files.
- **No config role.** The harness reads its settings from its process
  environment: `RenderSettings` computes the variables deterministically and
  `Start` hands them to the process it spawns (`harness/settings.go`). The
  harness does not mount `@deepseek-ai/dsh-settings-file`, whose hot-reload
  would layer `$DSH_HOME/settings.yaml` over the composition and let an agent
  edit inject an arbitrary inference route; nothing writes or reads that file.
  The owner's composition knobs are an allowlist (`harnessKnobs`,
  `parseKnobs`); `workspaceContext` is refused, because the file it would
  feed into the system prompt (`~/.dsh/AGENTS.md`) is agent-writable and in
  no role.
- **Chain entries outside the role set** go to `HandleLegacy`: `persona`
  (§5.4), and `settings.yaml`, whose pin is recovered through
  `LegacySettingsSeeder` (§5.5); any other is logged and ignored (§3).
- **The harness's own source is not tracked.** DSH invites agent
  self-modification of the harness's source — a system-prompt section names
  the checkout's path so its self-referential `dsh-tool-cordis` toolset can
  read and edit it. iData could hold code (a role is just bytes), but a
  durable, chain-anchored framework-source role needs a way to roll back to a
  baseline when an agent bricks itself, because `/reset` re-provisions from
  chain and would restore the bad edit; that primitive does not exist. So only
  the framework's data surface is tracked, and the harness code lives and
  dies with the container.

**The process half** (`harness/spawn.go`). `Start` runs
`node <package>/bin/0g-harness.mjs` as the agent user
(`privsep.AgentCommand`, working directory `$DSH_HOME`) with the environment
`environ()` builds, and returns once `127.0.0.1:8794` accepts connections.
The harness, with its platform plugins `seal-tools` and `subagent-guard`,
composes the plugin tree in-process — no loader, no profile, no `$DSH_HOME`
patch layer. It keeps one long-lived `Agent`, runs owner turns one at a time,
and routes each turn's output to whoever opened the turn: the owner request,
or the inbox for a turn the agent opened itself (a background job finishing,
a reminder coming due). Doctrine constrains the agent rather than a
permission dialog: no approval UI and the `danger-full-access` sandbox mode,
so privsep's kernel uid split is the isolation wall, not DSH's own sandbox
stack; and no structured ask-user tool, so a question reaches the owner as
plain assistant text and a plain follow-up message continues the same turn
context. The harness pins the `@deepseek-ai/dsh-*` family exact (the
family's `latest` dist-tags are mutually inconsistent).

`FrameworkRoutes` declares the owner surface, every route `Auth: bearer`, one
upstream, each listing its endpoints from the harness's `docs/PROTOCOL.md`
(protocol 1), and each advertised on `/hello` by its kind: `chat` (`/v1/`:
`/v1/chat/completions`, with `/v1/harness`, `/v1/interrupt` and
`/v1/compact`), `responses`,
`inbox`, `events`, `activities`, `tasks`, `task-feed`, `schedules`, `memory`,
`files`, `steer` and `sessions`. A client enables a feature only when the
agent declares its kind. What each capability plugin is, and why the rest are
deliberately unmounted, is the composition doc:
[`internal/framework/harness/README.md`](internal/framework/harness/README.md).
