# CONFIG_SURFACE.md

The owner's configuration channel: **one document per agent**, authored by the
owner, stored by attestor as an opaque blob, and placed by the framework
adapter where the framework reads it. This file is that channel's
reference — what the document holds, who may write it, how it reaches a
running container, what the platform computes instead of storing, and what
happens when a document will not boot.

Every claim here is sourced to a file:line. When behaviour changes, update
this file in the same PR.

Chinese counterpart: [CONFIG_SURFACE.zh.md](CONFIG_SURFACE.zh.md).

## 1. The five questions, answered

A setting is fully described only when all five are answered.

| Question | Why it cannot be dropped | Where it is answered now |
|---|---|---|
| **Who may write it** — owner / agent / platform | Without it there is no basis to accept or reject a change | §5 — four writers, four different authorities |
| **Persistence** — durable / this-boot-only / never stored | Conflating "not tracked" with "must never be tracked" is how a key reaches chain | §4 (one column) and §7 (the credential, which has none) |
| **Effect** — hot / harness restart / container rebuild | This is what decides whether a change needs a reset | §8 — every accepted change restarts the framework process, except one that changes only the version picks |
| **Domain** — the legal values | Without it there is no validation, and an agent can write itself into a non-booting config | §2, `Doc.Validate` — deliberately thin, and §2 says why |
| **Binding** — where the framework reads it | Where the value actually lands | §6, `RenderSettings` — the one adapter-specific step |

## 2. The document

`settings.Doc` (`internal/settings/settings.go:35`) is the whole owner-authored
vocabulary:

| Field | Meaning |
|---|---|
| `provider` | who serves the model. an ID from the signed platform registry (`GET /inference/providers`), seeded by `internal/inference/providers.json`; managed providers supply fixed endpoints; for the native `openai` and `anthropic` sealed fixes their official endpoints (§3) |
| `model` | the model id, spelled the way that provider spells it |
| `thinking` | the owner's reasoning-depth preference, one of `settings.Levels` = `{low, high, max}` (`settings.go:56`) |
| `others` | everything beyond the three named settings: the harness's own knobs (§6) — `json.RawMessage`, opaque (`settings.go`, `Doc`). It cannot choose the framework: every agent runs 0g-harness |
| `versions` | the layered runtime's version picks, `{sealed, harness}`, each a sha256 (`0x` + 64 hex). Only the layered flow reads it, and a pick runs only while the trust registry lists it (LAYERS.md §10) |

`others` is opaque on purpose, and the opacity is load-bearing in three
places at once: the platform does not parse it, attestor does not know it
exists, and the SDK mirrors it as an untyped member. Widening the vocabulary —
a new harness knob — is therefore a change in the adapter, not a schema
migration across three codebases. The platform's guarantee covers the
three named fields only; an overlay key is between the owner and that adapter,
and is not promised to survive a framework upgrade.

Extensibility runs one level up as well: the SDK's `SettingsDoc` carries an
index signature and passes an unrecognised top-level field through untouched,
so an older client cannot erase a newer setting on a read-modify-write
(`sdk/typescript/src/Settings.ts`). The Go side is the opposite by design —
`settings.Doc` has fixed members and drops what it does not know — and that is
safe only because the container never writes the document back. The one
exception is the migration seed (§10), which carries a recovered pin and
nothing else.

**Validation is deliberately thin** (`Doc.Validate`, `settings.go:102`):

- a blank `model` is the only fatal error, because the harness's `Start`
  fails without a pin (`framework/harness/spawn.go`, `Start`);
- `thinking` must be one of `Levels`, case-insensitively;
- `others` must be valid JSON, and nothing more;
- each `versions` pick must be `0x` + 64 hex.

A boot whose document fails `Validate` still starts where the adapter allows
it, but sealed then reports `warning` (`owner settings unusable (…); write the
agent's settings (provider and model)`) instead of `running` until a settings
push applies, e.g. on a clone whose new owner has written no settings yet
(`main.go`, `status.go` (`SettingsIssue`)). The attestor keeps that report on
the deployment row as `container_status` (the row's `phase` stays
`running`).

**An unlisted model is not rejected by the model advisory.** The CLI checks
the selected provider's configured catalog before signing; native providers
without a catalog accept manual IDs. Registry membership and credential binding
are enforced separately by `ResolveForRegistry`.

An empty blob parses to an empty document, not an error: that is an agent
nobody has configured yet, which is a legal state (`Parse`, `settings.go:75`).

**The inference credential is not in the document** — see §7.

## 3. What the platform computes, and never stores

`settings.Resolved` (`settings.go:60`) is a `Doc` plus everything the platform
works out for it on this boot: `Facts`, `Endpoint`, `APIKey`. Adapters only
ever see a `Resolved`; nothing persists one.

The runtime calls `settings.ResolveForRegistry(ctx, doc, credential, registry)`,
which checks the credential binding before resolving against this boot's immutable registry snapshot.
The metadata-only `settings.Resolve` helper remains for compatibility. This is where
the split which makes the whole channel work lives:

| | what it is | when you get it |
|---|---|---|
| `inference.ModelFacts` (`zgcompute.go:66`) | what is true of the MODEL whoever serves it: context window, output budget, whether it accepts `reasoning_effort`, and whether any of that came from the live catalog | always |
| `inference.Endpoint` (`zgcompute.go:91`) | wiring the PLATFORM supplies because the framework has no built-in for it: wire format, base URL, the env var its client reads the key from | for a registered managed provider; `nil` for a native provider |

The catalog is consulted by model id even for a native provider, because the
same model is usually listed there too — so an effort bound can be applied
off-router as well (`zgcompute.go:117-120`).

**Why the split is not cosmetic.** With facts and endpoint behind one
`provider == "0g-compute"` check, choosing a native provider would skip the
reasoning bound along with the endpoint wiring. Split, a native provider still
gets a bound, and a regression test pins exactly that
(`internal/settings/settings_test.go`,
`TestNativeProviderStillGetsBoundedReasoning`).

**0g-harness: every provider through sealed.** 0g-harness calls the model
only through sealed's inference route (`internal/inferproxy`;
`sealed/LAYERS.md` §4.2), native providers included. The route forwards to
`Resolved.Endpoint` for a registered managed provider, and for `openai` and
`anthropic` to their official endpoints, fixed in sealed
(`inference.NativeEndpoint`: `https://api.openai.com/v1` on the OpenAI wire,
`https://api.anthropic.com` on the Anthropic wire). Those are not registry
entries, so the registry the attestor serves cannot re-point them, and the
route hash a sealed key is bound to stays the same. The harness's
`SEAL_MODEL_BASE_URL` is the route's loopback address; the route puts the
owner's model on every request, appends the agent doc to the system prompt
and sets the key (`harness/spawn.go` `modelEndpoint`). It forwards model calls
only, by exact path under the route's base URL: POST `chat/completions`,
`messages` and `responses`, GET `models`, each with or without a leading `/v1`
(`inferproxy.endpoint`). With the owner's `webTools` switch on and the
search service `others.webSearch` picks payable, it also serves POST
`web/search` (the harness's `web_search`): a `{"query"}` body only, sent with
no agent doc to the 0G router's search, or as one OpenAI or Anthropic model
call with that provider's web search tool, and answered in the router's
result shape (`inferproxy` `websearch.go`); otherwise that path answers 404.
The further models `others.subagentModels` offers are routes of the same
proxy: one more model on the main route when it shares the main model's
endpoint and key, else a named route under `/p/<id>` with its own upstream,
key and models (`harness/modelroutes.go`). Only a provider sealed knows no
endpoint of is dialled by the harness itself.


Additional managed providers use only their own catalog/static metadata and declared
default protocol. They never inherit compute routing guesses or compatibility flags.
Provider IDs and endpoints are operator-published configuration stored by the attestor, not owner settings; see
[provider extension and rollout](../sdk/typescript/PROVIDERS.md).

### 3.1 `Effort()` has three outcomes and none may be collapsed

`Resolved.Effort() (level string, decided bool)` (`settings.go:201`):

```
("high", true)   apply this level
("",     true)   CLEAR any level — the catalog says this model rejects
                 reasoning_effort, and sending it is a hard 400
("",     false)  LEAVE whatever is there alone — the catalog was unreachable
                 or silent, so the platform knows nothing
```

Collapsing "unknown" into "clear" means a catalog outage strips the bound off
an always-thinking model, which then reasons without end and never writes a
reply — measured live on glm-5.3: 23k characters of reasoning over ten
minutes, zero visible output, stream killed upstream, against ~2.5min to a
full reply at `reasoning_effort=low` (`zgcompute.go:69-77`). An adversarial
review reproduced exactly this in the first cut of the channel; the test that
pins it is `TestCatalogOutageDoesNotDecide`.

Two more rules fold in here:

- a thinking-capable model with **no** owner preference still gets `low`,
  because an absent parameter is the unbounded case, not a neutral one;
- an owner who **did** state a preference gets it applied even during an
  outage. The level lands in the framework's own thinking knob, and the
  framework gates whether that reaches the wire on its own model metadata, so
  honouring a deliberate choice beats dropping it over an outage.

`inference.NormalizeEffort` (`zgcompute.go:137`) is the shared map onto what a
wire actually accepts: `medium`/`minimal` degrade to `low`, anything unknown
normalizes to unset, and `max` passes through at the owner's explicit request —
measured twice on the 0g router, glm-5.3 at `max` out-runs the ~600s stream
kill even on a trivial prompt, so the CLI warns at selection and the platform
passes the choice through rather than second-guessing it
(`zgcompute.go:143-149`).

### 3.2 `PersistableMaxTokens()`, and why nothing resolved is stored

`Resolved.PersistableMaxTokens()` (`settings.go:225`) returns the catalog's
output budget, or `0` for "write nothing", gated on
`ModelFacts.CatalogSourced`. The name heuristic's fallback is
`inference.HeuristicOpenAIMaxTokens = 8192` (`zgcompute.go`); persisted during
a catalog outage it would look hand-set forever after and starve a reasoning
model's shared thinking+reply budget into permanently empty replies.

That is why `Resolved` is recomputed every boot and stored nowhere: a stored
copy goes stale and then fights the computed value (`settings.go`, package
doc).

What the adapter hands the harness is `Resolved.RequestMaxTokens()`
(`settings.go`): `PersistableMaxTokens()` capped at
`RequestOutputCeiling = 32768` (`settings.go`), same `0` for "write
nothing". The catalog's `max_completion_tokens` is a capability — the most one
reply may ever be — not a per-request value, and the harness sends its
configured budget on every request. Where a server checks prompt + budget
against the context window, the capability can take most of it: the router
lists deepseek-v3 at 147456 of a 163840 window, which leaves 16,384 tokens for
the conversation; capped, 131,072 (catalog, 2026-10-19). 32768 is over twice
the largest completion measured (~13.6K tokens, glm-5.3 at effort=max). On the
wire, 0g-harness sends it as `max_completion_tokens`. One call sits lower
still: 0g-harness's compaction summary (`/compact`) is capped at 16384
(0g-harness `src/composition.mjs` `COMPACT_SUMMARY_MAX_TOKENS`; with no catalog budget, the
engine's own 8192): it carries about a turn's input
at the moment the history is longest, so wherever a server checks prompt +
budget against a limit, the smaller budget leaves it more room than a
turn has; 16384 is 3x the largest summary measured (5,239 output tokens for a
33.9K-token prompt at effort=max).

0g-harness sends the system prompt as a `system`-role message, never
`developer` (0g-harness `src/composition.mjs`,
`compat.supportsDeveloperRole: false`): zg compute confirmed (2026-10-19) that
Tencent's and 0G's self-hosted backends do not support the `developer` role.
Long glm-5.3 conversations with that role and prompt + budget at ~196,608 or
more failed with HTTP 400 code `400001`; the same requests with the prompt as
`system` went through 65 times out of 65 (2026-10-16). The output cap does not
decide this.

## 4. Where the document lives, and how it reaches a container

```
stored     attestor, deployments.settings (JSONB), beside `framework` and
           `sandbox_id`  (attestor/crates/shared/src/schema.sql:141)
delivered  the /provision response, ECIES-encrypted to the SAME container
           pubkey that already carries agent_seal_priv
applied    manager PreStart → adapter.RenderSettings, before EVERY spawn
```

**Why `/provision` and not the sandbox env.** The env block of an owner-signed
sandbox envelope is supplied only at container **create**; `start` carries
none, so a resumed container would come up unconfigured. `/provision` runs on
every boot, resume included, which is why the document rides the channel that
was already carrying the seal key
(`attestor/crates/api/src/routes/provision.rs:12-16`,
`internal/provision/provision.go:74-83`). The reasoning level used to ride the
create-time env as `SEAL_OWNER_THINKING`; it does not any more
(`sdk/typescript/src/AttestorClient.ts`, `sandboxEnv`).

**attestor never looks inside.** It keeps the bytes, hands them to the
container, and gates access — it never parses, validates or logs the contents,
and no identifier in `routes/settings.rs` names a settings field. That is the
property that lets the vocabulary grow without an attestor change, and the
file's own header says not to trade it for a "nicer" typed API
(`attestor/crates/api/src/routes/settings.rs:5-12`).

**The document has no column-level encryption.** `deployments.settings` is a
plain JSONB column in the attestor Postgres, which sits on the tapp FDE volume
(§7); the ECIES layer is transport-only, to the container pubkey. Within the
attestor, what protects it is that it never leaves attestor except to the owner
or to the container: the field is `skip_serializing`
(`attestor/crates/shared/src/types.rs` (`Deployment`)), so `GET /deployment/:seal_id`
does not carry it, the owner tier of `/deployments` deliberately omits it
(`routes/deployments.rs` (`OwnerDeployment`)), and `GET /settings` is owner-signed (§5).
That matters because the opaque `others` section is owner-authored free
text — nothing strips a literal credential an owner pastes into it.

**A settings blob that fails to decrypt is dropped, not fatal**
(`internal/provision/provision.go:154-156`). An agent that boots unconfigured
beats one that refuses to boot.

**The boot path verifies no owner signature.** The container takes the
document from the `/provision` response on the strength of the attestation
chain that already authenticated that call; it does not re-check an owner
signature over the document itself. The design note that proposed storing the
owner's signature alongside the document, so the value would be
self-authenticating rather than trusted because attestor says so, was **not
built** (§11). The one signed-at-rest artifact in this area is the container's
own seed message (§10), and that one is signed by the agentSeal, not the
owner.

## 5. Who may write it

| Writer | Endpoint | Authority | Durable? | Takes effect |
|---|---|---|---|---|
| owner | `POST /settings` (attestor) | EIP-191 over `AgenticID.Settings.v1:0x<sealId>:<ts>:<base version>:<sha256 hex>`; ±300s; signer compared to the **live on-chain owner** | **yes** | next boot |
| owner | `POST /_seal/settings` (container) | EIP-191 over `0GSealSettings:0x<sealID>:<ts>:<sha256(body)>:<audience>`; same live-owner rule | no | immediately |
| a delegation record holder | the two endpoints above | the same messages, signed by the holder's key with `X-Delegation-Record` and `X-Delegation-Signature`, under a `session` record (the session preset lists `settings`) or an `operator` record listing `settings` (`docs/delegation-permissions.json`; `ARCHITECTURE.md` §7) | as the owner's | as the owner's |
| agent | `POST $SEAL_SIGN_SOCK/settings` | the 0600 unix socket IS the credential | no | immediately |
| container | `POST /settings/seed` (attestor) | agentSeal signature; lands only on a row that has never been configured | yes, once | migration only (§10) |

Reads mirror writes. `GET /settings?seal_id=…` carries the same owner
signature minus the digest — the read form of the message simply ends at the
base version, because there is no body to bind to
(`attestor/crates/shared/src/auth/settings.rs` (`owner_read_message`),
`routes/settings.rs` (`ReadParams`)). It is the only way to read the document.

### 5.1 The durable path — attestor

The signature covers a **digest** of the document rather than the document,
because the signed statement rides an HTTP header: headers must stay short and
ASCII, while the document may be large and non-ASCII (the SDK's `btoa` is
Latin-1 — CJK throws, and `"café"` encodes to different bytes than were
signed, surfacing as a bogus "signer mismatch"). attestor hashes the raw
`settings` slice of the body exactly as it arrived (`serde_json`'s
`RawValue`), never a re-serialization, whose key order would be attestor's and
not the signer's (`auth/settings.rs:36-39`, `types.rs` (`ContainerReportStatus`)).

The signer is checked against the owner read **live from the chain**, not the
indexed `owner` column — a lagging indexer would let a seller keep configuring
an agent they already sold. Pre-mint there is no on-chain owner, so the
deployer recorded at `/deploy` is the only known authority, and an RPC error
fails closed (`routes/settings.rs` (`authorize_owner`)). Same rule as `lifecycle_auth`.

**Every write is a compare-and-swap.** `base version` in the signed message is
the version the writer read before editing (0 = "I believe there is no
document yet"), and the comparison happens inside the `UPDATE`, so two writers
racing cannot both win (`routes/settings.rs` (`handle`, the POST),
`crates/shared/src/repo.rs` (`set_settings`)). A stale base is HTTP 409 carrying the
current version. Three holes close with one field: a captured request cannot
be replayed to reinstate a superseded document, two clients cannot silently
overwrite each other, and a client that never read cannot blind-write over a
document it has not seen. The SDK raises `SettingsConflictError` and
deliberately does not retry — re-applying the same edit is how the other
writer's change disappears (`sdk/typescript/src/Settings.ts`).

`settings_version` is both that CAS token and the count of accepted writes; it
says nothing about contents (`schema.sql:161`). A client may also echo
`base_version` in the request body; when it does, it must match the signed
one — the signed message is the authority, and a mismatch is a 400 rather
than a quietly-preferred value.

A write here reaches the agent at its next boot, not now. The CLI says so in
as many words: *"saved. The container applies it on its next boot."*

### 5.2 The hot path — the container

`POST /_seal/settings` exists so that changing a model or a thinking level
stops requiring a container rebuild (`internal/proxy/settings.go:54`); `GET`
on the same route returns the document currently in force, so an owner can
read before writing.

The POST's signature is additionally bound to a `sha256` of the request body,
carried as a fifth field of the signed message. Without it the signature
attests only to WHO is calling, and anything able to alter the request in
flight could keep a valid signature while substituting a different document
(`internal/proxy/proxy.go:446-449`). The body is bounded at 256 KiB
(`internal/proxy/settings.go:18`) — an unbounded read on an owner-facing route
is an easy denial.

The applier `main.go` registers (`main.go:903`) does three things in a fixed
order: swap the in-force document, render it, restart the framework process —
**and roll the swap back if the render fails**, so a document that cannot be
rendered never becomes the one the next crash-restart picks up. A document
that fails `Validate` is rejected before anything is applied, so a push that
cannot take effect cannot take the agent down.

**This path does not persist.** It changes the document this container runs
on; attestor's copy is untouched, so a recreate comes back to whatever the
owner last wrote through §5.1.

### 5.3 The agent's own lever

`GET $SEAL_SIGN_SOCK/settings` exposes a read-only runtime view on the internal
0600 socket: provider, model, thinking and managed route URL/format, registry
version and route hash. It reads sealed's successfully rendered state, not the
attestor's pending document. It excludes keys and arbitrary framework config,
and returns 503 before readiness.

`POST $SEAL_SIGN_SOCK/settings` rides the socket the agent already uses to
register services and to obtain agentSeal signatures. It is reachable only
over the 0600 unix socket inside the container, so the agent process is the
only possible caller and no signature is involved — the socket is the
credential (`internal/proxy/sign.go:94`, `internal/proxy/settings.go:148`).

The agent may change **`thinking`, and nothing else**. The handler strict-
decodes a one-field body (`DisallowUnknownFields`) and refuses anything more
with a 403 that names the owner channel — loudly, not by silently dropping the
key, so the agent learns the boundary instead of retrying into it. The rest of
the document is what is in force: the agent does not own the parts it cannot
ask about (`internal/proxy/settings.go`, `handleAgentSettings`).

Session-only durability alone was the wrong bound, and scoping is the fix for
a hole the PR #164 review demonstrated: an unscoped overlay let the agent
re-point `provider`/`model` — the owner's spend and routing — and replace the
owner's `others` section wholesale, for the container's remaining life,
which can be long. The lever this path exists for is "think harder on this
task"; that is one field, so one field is what the socket accepts.

Same validation, same render, same restart — but **nothing is persisted**, and
the response says so (`"durable": false`). The money and the asset are the
owner's. The structural consequence is that an agent cannot configure
itself into a state it will not boot from, which is how agent 3586004 bricked
itself by hand-editing its framework config
(`internal/proxy/settings.go:120-129`). If a render of the agent's document
fails, `main.go` re-renders the owner's, so a rejected attempt cannot leave the
framework half-configured (`main.go:943-948`).

## 6. Where the framework reads it — `RenderSettings`

`framework.Framework` has one method for it
(`internal/framework/framework.go`):

```go
RenderSettings(ctx context.Context, s settings.Resolved) error
```

It places the document where THIS framework reads it. It is the one piece of
the channel that cannot be shared, because only the adapter knows its own
dialect. It runs before every `Start` and again on every accepted push, so a
fix shipped after an agent was minted reaches that agent on its next boot
instead of only at mint time.

**Two rules the platform relies on** (`framework.go`, `RenderSettings`):

1. **Idempotent.** Same `Resolved` in, same bytes on disk out. The watcher
   hashes disk state every 30s (`internal/watcher/watcher.go`); a
   non-deterministic render would report drift on every tick.
2. **Platform values win.** Apply the owner's opaque `others` overlay
   FIRST, then write the platform-owned keys over it — endpoint, effort bound,
   output budget, and any credential or per-boot token. *Ordering, not an
   exclusion list*, is what keeps an overlay from disabling bounded reasoning
   or pinning a wire format the catalog later changes, and it keeps holding
   when a new platform key is added.

0g-harness (`harness/settings.go`, `RenderSettings`) renders into the harness
process's environment only, and reads `others` through a typed knob allowlist
(`harnessKnobs`, `parseKnobs`: `toolJobs`, `subagents`, `schedule`,
`maxParallelToolCalls`, `mcpServers`, the memory, web and subagent-model
knobs; the table is in `internal/framework/harness/README.md`). It has no
config file to render into, deliberately: DSH's own `settings.yaml` is served
by `@deepseek-ai/dsh-settings-file`, which the harness does not mount, because
its hot-reload would let an agent's edit inject an arbitrary
`baseURL`/`apiKeyEnv` into a live process. Nothing writes or reads that file.

**An overlay must never be able to take the boot down.** `parseKnobs` is
best-effort for every way an overlay can be wrong — wrong type, out of range,
not an object at all — because `RenderSettings` runs from `PreStart` before
EVERY spawn, so an error there is not a rejected push but an agent that will
not boot, and it keeps not booting because the document that caused it is the
one attestor stores. A rejected value falls back to the shipped default and
says so in the log, and the knobs around it still apply.

The knob set is an allowlist rather than a pass-through for one specific
reason: `workspaceContext` is recognised and **refused**, because it feeds an
agent-writable file (`~/.dsh/AGENTS.md`, carried by no role) into the system
prompt. That is a platform-boundary move, not a composition preference, and an
owner knob must not be able to make it (`harness/settings.go`, `harnessKnobs`).

## 7. The credential

The inference API key is `Resolved.APIKey` (`settings.go`): it arrives in
the container's environment, is never part of `Doc`, and is persisted nowhere.
It can arrive sealed: when the attestor advertises
`secret_env_scheme`, the SDK ships it as `SEAL_SECRET_ENV` — ECIES to the
agentSeal public key, owner-bound — and `main.go` opens it after Phase 2,
before any adapter runs (`internal/secretenv`). V2 plaintext binds a provider ID; v3 additionally binds the endpoint/protocol
route hash and accepted registry version/digest. The pinned historical registry
is fetched and verified once on each boot, including stop/start;
its route must match before rendering. Legacy plaintext/v1 keys are compute-only. An explicitly supplied
ciphertext that fails validation refuses plaintext fallback and settings
rendering, and records `secret_env_not_applied: <reason>`. The credential
set's model key for the settings' provider (`model.<provider>`, CREDENTIALS.md)
takes the place of this key and is bound the same way. A hot provider change
with no key for the new provider returns HTTP 409 `CREDENTIAL_PROVIDER_MISMATCH`
before changing the live document; `cred <agent> set model provider=…` (or a
reset with the key) supplies it.

The harness does not hold the key: sealed's inference route sets it on the
endpoint's host (through the credential proxy when that holds it), and the
harness's `SEAL_MODEL_API_KEY` is the placeholder `sealed-inference-route`
(`harness/spawn.go` `holdInferenceKey`, `routedKeyPlaceholder`). Only for a
provider sealed knows no endpoint of does the key go into the harness
environment — never into the deterministic, logged `settingsEnv` slice
(`harness/settings.go` `settingsEnv`). No role holds a config file, so the
key cannot ride to chain in one.

Where the key rests *before* the container exists is worth stating precisely,
because a grep is misleading. There is no
`api_key` column and the string appears nowhere in the attestor crates: the
key rides inside the opaque `env` map of the owner-signed sandbox envelope
(the SDK sets `env.API_KEY` in `sandboxEnv`,
`sdk/typescript/src/AttestorClient.ts`), and the envelope is cloned into the
deploy job payload, which the job row stores as plain JSON on the attestor's
Postgres. That database sits on the tapp FDE volume
(`x-tapp: data: encrypted` in `attestor/docker-compose.yml`), and the row holds
the payload only while the job is pending: the claim clears it, as does every
path that fails the job before it runs (`attestor/crates/shared/src/jobs.rs`
(`claim_next`, `reap`)). The cleared rows in `done`/`failed` are swept after
`ATTESTOR_JOB_RETENTION_SECONDS`, default 3600 (a reaped row once the reaper's
follow-up for it has run)
(`attestor/crates/shared/src/jobs.rs` (`sweep_expired`), `attestor/.env.example`).
So the secret tier means *on the encrypted volume, held only until a worker
claims the job, never durable* — not "nowhere". Anything that turns it into an
indefinite row is a real change in exposure and needs a purge story, not just
an encrypt story.

## 8. When a change takes effect

Every accepted change restarts the framework process, except one that changes
only `versions` under the layered flow: it swaps the document in force and
restarts nothing, and the version rule restarts only the layer it switches
(`Doc.OnlyVersionsChanged`, LAYERS.md §3.1). Otherwise there is no ladder:

- `manager.StartParams.PreStart` (`internal/manager/manager.go`) runs the
  render immediately before EVERY `adapter.Start` — the first one, a `Reload`,
  and a crash-restart alike. `main.go` points it at
  `adapter.RenderSettings(ctx, settings.ResolveForRegistry(ctx, live.get(), credential, registry))`.
- Both push paths render and then call `manager.Reload`, which is Stop+Start.
- sealed never triggers a container rebuild: that costs money and is the
  owner's call.

**Why `PreStart` and not `RuntimeContext`.** `RuntimeContext` is captured at
the initial `Start` and replayed verbatim on every restart, so anything
carried in it is frozen for the container's life and a change applied at
runtime would be reverted by the next crash-restart.

> `RuntimeContext` carries no thinking level; a comment at that spot
> (`framework.go`, `RuntimeContext`) records why nothing like it may be added:
> anything carried in that struct is frozen at boot and replayed on every
> restart.

### 8.1 The single-driver seat

Restart-on-apply creates an interaction hazard **this channel itself
introduces**: with two owner windows open, a settings push from window A
restarts the harness under window B mid-conversation — B's in-flight turn is
killed (the conversation itself now survives the restart — CONVERSATION.md) and
the model it was talking to silently changes. The seat closes it with WeChat
login semantics: **one driver at a time, the newest login wins, the displaced
window finds out the moment it next speaks.**

- **Claim.** `POST /_seal/claim` — owner-signed (tag `0GSealClaim`, the same
  `<tag>:0x<sealID>:<ts>:<sha256(body)>:<audience>` grammar as the settings
  push), body `{"instance": <id>}`. A claim always wins the seat
  (`internal/proxy/occupancy.go`). The CLI generates a random instance id per
  process (one CLI process drives one session at a time) and claims
  best-effort on connect.
- **Speak.** Every chat `POST /v1/*` and the settings push carry
  `X-Client-Instance`. First speaker with an id sits down without a claim; a
  different id while the seat is held gets **409** ("in use by another client
  since …"), which the CLI turns into a notice and a session exit — re-enter
  to take the seat over.
- **Boundary — deliberately NOT a security boundary.** Headerless callers
  bypass the gate untouched: agent scripts, older CLIs, and third parties
  calling the agent's public services never see it. The seat is
  self-collision protection among the owner's own cooperating clients;
  authorization stays where it was (owner signatures, agent socket).
- **Restart clears it.** The seat lives in proxy memory only — a container
  restart empties it, and the next speaker sits down. Nothing is persisted,
  nothing reaches attestor or chain.

## 9. When a document will not boot

The dangerous combination is an owner pushing a document that prevents boot
**and** the container being recreated, which wipes any copy the container
kept. The harness does not start without a usable pin, so that pair would
take the agent offline with nothing to fall back to. Last-known-good therefore
lives server-side, in three columns
(`attestor/crates/shared/src/schema.sql:152,172,184`):

| Column | What it holds |
|---|---|
| `settings_last_good` | the last document a container actually BOOTED on |
| `settings_confirmed_version` | the version `settings_last_good` holds |
| `settings_attempts` | how many boots have been served the current unconfirmed document |

**Promotion** requires a `running` / `warning` report bound to the active boot
receipt. Each `/provision` issues a receipt: a random token of 64 lowercase hex
characters, ECIES-encrypted to the container (`{"token":"…"}`, no MAC).
`container_status_bindings` stores the active receipt hash (`sha256(token)`),
ticket hash, generation, authorized owner/sandbox, and the settings version and
SHA-256 digest that boot was served (`served_settings_version`,
`served_settings_digest`). Before an owner-authorized create, the worker
generates a separate ticket and injects the reserved internal
`SEAL_BOOT_TICKET` environment value; owner env cannot override it. sealed
reads `GET /provision?seal_id=…` for the generation and whether the attestor
still needs the provider's certificate (`certificate_required`), then signs
`ProvisionBoot.v1:0x<seal>:<generation>:<sha256(ticket)>:<boot id>:<start ns>`
(raw keccak256, container key) and POSTs it, with the certificate only when
required. POST checks the ticket, the private-key proof (against the
certificate's pubkey on the first provision, the recorded one afterwards) and
the actual sandbox identity, and rechecks the live chain owner. Replayed or
older boot requests cannot rotate receipts. The ticket is scrubbed before
spawning the framework. The same answer carries `owner_since` in the clear:
the unix time the live owner got the agent (0 when it was never transferred,
and when the field is absent or not an integer). It is not a setting: sealed
keeps it for the life of the boot and refuses with it every delegation record
issued before that time (`ARCHITECTURE.md` §7).

Stop and startup failures revoke receipts in the same transaction, including a
resume the sandbox provider reports as not started; a failed resume never
deletes the sandbox. Resume opens a generation before sandbox.start. Reset
fences the old generation before resetting settings attempts, so delayed
requests cannot consume the new boot's retry. Before the new sandbox ID is
persisted, provisioning returns 409; sealed re-reads the authorization and
retries, signing each attempt afresh under one boot ID, with backoff from 1 s
doubling to 30 s, until 10 minutes after sealed starts. Creation/ID
persistence failures revoke the ticket and clean up the new container. Transfer
cleanup targets the captured old sandbox ID and preserves a newer owner's
authorized container.
Queued owner operations recheck the live chain owner before execution.

sealed attaches the digest of the original provisioned document only after it
uses that document to start the framework successfully. The raw-keccak
`StatusReport.v2` signature covers the receipt hash and applied settings digest.
After verifying the receipt, attestor locks the deployment and checks the active
receipt, updates status/liveness, and confirms settings in one transaction
(`routes/status.rs`, `repo.rs::apply_status_report`). Promotion requires the
served version recorded on the binding row to equal the current
`settings_version` and its digest to match the reported one. A fallback
version cannot confirm the current document. Delayed old container heartbeats
and documents pushed mid-run cannot bless new settings.

A report without a receipt is refused, and sealed never sends one: it requires
both the encrypted receipt and the boot ticket. This release changes the
provider's certificate (v3), the attestor TLS statement and the `/provision`
request together: deploy the provider, build the sealed image and add its
hash to `validFrameworkHashes`, then upgrade the attestor, and recreate every
agent (a restart replays the old container env). sealed needs no new operator
environment variables.

**Fallback** is keyed on repeated attempts, not on an error report.
`/provision` bumps `settings_attempts` while the current version is
unconfirmed, and past the first attempt it serves `settings_last_good`
instead: the first boot after a push always gets the owner's current document
(a read-time preference for last-known-good would mean a new document could
never earn a confirmation), and a container that keeps coming back without
ever reporting `running` gets the last one that worked
(`routes/provision.rs` (`settings_for_boot`)). Attempts are counted per boot:
sealed retries a failed or lost `/provision` under one boot ID, and such a
retry is the same attempt, so it gets the same document
(`deployments.settings_attempt_boot`). A failure to record the attempt is treated as
"first attempt" and serves the current document — the bookkeeping must not be
able to fail the boot.

Rolling back on an error report was tried and is wrong, and `routes/status.rs`
now does nothing to the document on `Error` (`routes/status.rs` (`handle`, the Error branch)): an error
report arrives on every failing heartbeat, for any reason, so reverting there
made it impossible to land a configuration change while an agent is unhealthy
— exactly when an owner most needs to.

A write or a promotion resets `settings_attempts` to 0, so a fresh document is
always owed its own first attempt (`traits.rs` (`flip_stale_heartbeats`), `:467`).

An owner-authorized fresh sandbox also retries the current unconfirmed revision.
Before create, the worker resets its attempt counter against the version it read;
a concurrent settings write is protected by the version check. The document,
its version and last-known-good stay unchanged. This lets reset recover after a
provider switch without repeatedly serving the old provider fallback to the
new credential. Automatic container reboots retain the fallback policy.

## 10. Migration: a pin in a retired chain role

An agent can carry its pin in a chain role 0g-harness does not declare: the
retired `settings.yaml` role, or the mint-time `persona` seed. Bootstrap
Phase C hands every chain entry whose role is outside `Roles()` to
`HandleLegacy` (`startAgent` in `main.go`), and the optional
`framework.LegacySettingsSeeder` (`framework.go`) is how the adapter hands
what it recovered back to the platform. `main.go` consults the seeder
**only** when the provisioned document names no model — so a real document
always outranks a recovery — and persists what it gets with
`report.SeedSettings` (`internal/report`).

The ordering is not incidental: the uploader rebuilds the chain entry list
from `Roles()` and commits it wholesale, so the first drift commit drops the
undeclared role. If the pin has not been read out and persisted by then, it
is gone.

`POST /settings/seed` is signed with the **agentSeal**, not an owner key,
because no owner is present at boot. attestor therefore treats it as strictly
weaker than an owner write and guards it three ways
(`routes/settings.rs` (`handle_get`), `traits.rs` (`set_settings`)):

- **seed-only**, and the guard is `settings_version = 0`, not merely
  `settings IS NULL`: once any document has existed the seed is spent for
  good, so a captured seed request cannot re-plant itself after the owner has
  configured and then cleared something;
- **ghost containers** — `agentSeal_priv` is derived deterministically from
  the `seal_id`, so every container ever spawned for this agent holds it,
  orphans included. The signature proves the key, not the container, so a row
  with no `sandbox_id` on record is acknowledged with 200 and ignored (the
  same guard `/status` applies; a hard error would only make a
  fire-and-forget caller retry);
- **replay** — the seed message carries no nonce, so a captured copy stays
  verifiable forever. What is not forever is what it can do: the first
  document, whoever sends it, spends the capability for the life of the row,
  and a replay before that can only plant the document the honest boot was
  about to plant anyway.

**Both legacy sources.** 0g-harness recovers the pin from its retired config
role `settings.yaml` (`handleLegacySettings`) AND from the mint-time `persona`
seed (`seedFromPersona`) — the latter matters because an agent that never
committed drift carries its pin in the seed and nowhere else. The two sources
cannot coexist on a real chain (the drift commit that first writes the config
role drops `persona` in the same wholesale array rebuild), but the adapter
still ranks them explicitly (`legacySource` + `stashSeededPin`) so a
hand-assembled chain gets a deterministic answer instead of a Phase C order
coin flip. A retired framework's own config role (`openclaw.json`,
`config.yaml`, `models.json`) is not read for a pin: the conversion
(LEGACY(framework-migration),
[`docs/framework-migration.md`](../docs/framework-migration.md)) leaves it to
`HandleLegacy`, which logs and ignores it. Half a pin (provider or model alone) recovers
nothing: what comes back is persisted as the owner's document, and a stored
half-document would fail every later boot while outranking the recovery each
time. Nothing on either path may fail a boot — a malformed entry logs and
leaves the agent on whatever document attestor already holds.

## 11. Considered and dropped

Kept so the next person does not re-derive them. The first five all solved
"configuration is on chain but should not convey"; taking configuration off
chain dissolved the problem they addressed.

- **Encrypting settings to a key derived from the owner's pubkey + tokenId** —
  the only party that must read them unattended is the TEE, not the owner, and
  wallet-side decryption (`eth_decrypt`) is deprecated.
- **A third role tier: "tracked but owner-scoped, reset on transfer".**
- **Resetting owner-scoped roles when sealed detects a new owner at boot.**
- **A small on-chain `settings` role.**
- **Validating the agent's file edits on the watcher's capture path** — the
  agent's channel not persisting removes the need.
- **A declarative `EffectOf(key) Hot | HarnessRestart | Rebuild` ladder on the
  adapter interface.** Designed, not built: every accepted change restarts the
  framework process (§8), and a one-rung ladder is a contract nobody can get
  wrong by leaving it out.
- **Storing the owner's signature over the document alongside it**, so the
  container could verify it at boot rather than trusting attestor (§4). Not
  built; the container trusts the `/provision` channel.
- **Rolling back to last-known-good on a container error report** — built,
  then replaced. An error report arrives on every failing heartbeat, so it
  made a configuration change impossible to land while an agent was unhealthy.
  The attempt counter replaced it (§9).

## 12. Open gaps

- ~~Agent-socket discoverability~~ — closed. Injected capabilities document
  the internal GET query and thinking-only POST, without an owner signature.
- **What the agent writes transfers with the asset.** A secret the agent
  writes into a tracked role — `memory/`, `memory-public/`, `skills/`, the
  persona — is encrypted to 0g storage **and conveyed to the next owner on
  transfer**. Scrubbing is not the fix: a secret written in prose ("my key is
  the sk- one") is not reliably detectable. The owner's credentials, the
  inference key included, have a channel that keeps the value in sealed (§7,
  [CREDENTIALS.md](CREDENTIALS.md)); the exception is a provider sealed knows
  no endpoint of, whose key is in the harness process's environment, and for
  an agent with shell or file reach "process env only" is not a
  confidentiality boundary. The agent doc should also state the mechanism
  plainly: *what you write into memory transfers with the asset.* That is an
  observability fact, not a behavioural instruction.
- **The owner's opaque overlay is unscanned free text.** An owner who pastes a
  literal key into `others` has put it in a plain JSONB column. Nothing strips
  it; the only protection is that the column is neither public nor
  chain-tracked (§4).
