# Runtime operator API

[中文](./OPERATORS.zh.md)

An NFT owner may appoint one operator for a minted agent and grant it a list of
permissions. The operator creates, funds, acknowledges and controls its own
sandbox, and performs the owner operations its permissions name. With every
permission it does off-chain what the owner does with the agent, except take
the owner's credentials: it can have the agent use them, never read, change or
approve the reveal of them. NFT ownership, cloning, the grant itself, the
owner's notification address and every contract call remain the owner's. No
sandbox protocol or contract change is needed. See the [SDK workflow](../sdk/typescript/OPERATORS.md).

## Permissions

The owner names each permission in the signed grant; there is no wildcard. The
names are the shared table [`docs/delegation-permissions.json`](../docs/delegation-permissions.json),
which the attestor, sealed and the SDK each test against.

| Permission | Attestor | sealed (see [sealed/ARCHITECTURE.md](../sealed/ARCHITECTURE.md) §7) |
|---|---|---|
| `start` | `POST /start` (resume, and a create of the first sandbox) | — |
| `stop` | `POST /stop` | — |
| `recreate` | `POST /reset`; a `/start` or `/retry` create that replaces an existing sandbox; a create of the first sandbox | — |
| `retry` | `POST /retry` | — |
| `status` | `GET /deployments?operator=` | — |
| `session` | — | `0GSealAuth` (the harness bearer), `0GSealClaim`, `0GSealClear`, `0GSealCompact`, `0GSealRestart` |
| `logs` | — | `0GSealLog`, `0GSealSignatures` |
| `settings` | `GET` / `POST /settings` | `0GSealSettings` |
| `credentials` | `GET` / `POST /credentials` and `GET /credentials/pending`, for the operator's own credential set | `0GSealCredentials`, `0GSealCredAudit`, `0GSealCredBrowser`, `0GSealCredDisconnect`, `0GSealCredLogin`, `0GSealCredPending`, `0GSealCredDecide`, and the EIP-712 `CredentialSet` and `Approval` signatures, for the operator's own entries |
| `merge` | — | `0GSealMerge` |

`session` hands the operator the owner's harness bearer, the same token the
owner gets: inside the agent the operator acts as the owner on every route the
harness serves, approving skill proposals (plugin code included) and writing
memory the agent keeps as the owner's among them.

`credentials` lets the operator give the agent keys of its own (web logins
excepted, which stay the owner's): a credential set it signs, beside the
owner's, that it alone can change. It never reaches
the owner's set: the operator cannot read, change, approve the reveal of, or
refer to the owner's entries (`sealed/CREDENTIALS.md`, Holders).

Never delegated: `PUT /operator`, `POST /clone` and every AgenticID contract
call, transfer included. A name outside the table cannot be signed into a
grant. `GET` / `POST /credentials/notify` sets the signing wallet's own address
and is never signed for another: an operator registers its own and, beside the
owner, is emailed what it can act on: the agent's pending credential requests
while its grant lists `credentials` (the agent's count, the owner's requests
included), its own credentials a week before they expire, and releases that
ask to move the agent while its grant lists `recreate`.

Every owner-signed check makes one decision (`authorize_delegate`,
`crates/shared/src/auth/operator.rs`): the signer is the live NFT owner, or the
signer is the operator the current grant names, the grant lists the
permission, and the grant is valid. A valid grant carries the live owner's
signature over its exact bytes for this chain, contract and agent, holds the
stored revision (an indexed transfer invalidates it), has an accepted and
canonical checkpoint, names an operator and has not expired. The operator
signs exactly what the owner signs, with its own wallet: the same
`X-Auth-Message` / `X-Auth-Signature` messages, EIP-712 documents and sandbox
envelopes. An operator's sandbox envelope also carries the `agentic_id`
binding described under [Lifecycle](#lifecycle).

## Reading the grant

`GET /operator?seal_id=0x...` returns public routing metadata: `seal_id`, the live
NFT `owner`, `operator` (or null), `version`, `expires_at`, `permissions` (the
effective list, `[]` without an operator), `allow_recreate` (whether
`permissions` lists `recreate`), `grant` and `checkpoint: null`.

`grant` is the owner-signed grant behind `operator`:
`{"version": <int>, "signed_message_b64": "<b64>", "signature": "0x<hex>"}`, the
object `/provision` hands the container as `operator_grant`. It is null when no
current grant names an operator (none, revoked, expired, or invalidated by a
transfer). Clients verify the owner's EIP-191 signature over the exact decoded
bytes against the on-chain owner themselves, and read the operator and
permissions from those bytes, rather than trusting the summary. The grant signs public
data, and replaying it through `PUT /operator` fails the version and
`issued_at` checks.

GET applies the same grant check authorization does, including that the
grant's checkpoint is still canonical: a grant that fails it reports no
operator (`operator`, `grant` null), and a chain that cannot be read answers
503 `operator_checkpoint_unavailable`. It fetches no new chain tip or
historical owner. The response is not proof of authorization; runtime
acceptance and execution perform authoritative checks. Before mint it reports the deployment owner with
no operator, preserving existing owner lifecycle and retry requests. It never
returns credentials or container proof material.

Only appointment needs `GET /operator?seal_id=0x...&checkpoint=true`, which returns
the same summary plus a fresh end-of-block `checkpoint: {number, hash}`. Before
mint its checkpoint remains null. The anchor uses the latest block, not an older
confirmed block that could precede an ownership round trip.

## Writing the grant

`PUT /operator` accepts `{seal_id, signed_message_b64, signature}`. The current
NFT owner signs the exact JSON bytes with EIP-191. The attestor reads the
directive with unknown fields refused. The signed directive contains:

| Field | Meaning |
|---|---|
| `domain` | `AgenticID.Operator.v2` (or `AgenticID.Operator.v1`, below) |
| `chain_id`, `contract`, `seal_id` | The environment and agent being delegated |
| `owner` | The current on-chain NFT owner |
| `base_version` | Version returned by GET; writes compare and swap |
| `operator` | Operator wallet; null revokes. Never the agent's own agentSeal address (HTTP 400, and a stored grant naming it is not honoured) |
| `permissions` | The permission names granted, each once; at least one with an operator, `[]` with a null operator |
| `expires_at` | Unix seconds, or 0 for no time limit. From then on nothing the operator signs is accepted and sealed unloads its credential set; what it already obtained in the running boot (the harness bearer, a reveal it approved) lasts until that boot ends. Revoke to cut it off at once: every grant write retires the boot |
| `issued_at` | Unix seconds within five minutes of the write |
| `checkpoint` | For appointment, non-null `{number, hash}` from GET with `checkpoint=true`; for revocation, null |

Example appointment:
`{"domain":"AgenticID.Operator.v2","chain_id":16602,"contract":"0x…","seal_id":"0x…","owner":"0x…","base_version":3,"operator":"0x…","permissions":["start","stop","session"],"expires_at":0,"issued_at":1765000000,"checkpoint":{"number":123,"hash":"0x…"}}`.
A revocation signs `"operator":null`, `"permissions":[]` and `"checkpoint":null`.

An `AgenticID.Operator.v1` directive carries `allow_recreate` (boolean) in place
of `permissions` and reads as `["start","stop"]`, plus `"recreate"` when
`allow_recreate` is true. Stored v1 grants keep this meaning.

HTTP 400, with nothing stored, for: an unknown permission name (including
`all`, `*`, `transfer`, `clone` or `operator`), a name listed twice, an empty
list with an operator, a non-empty list with a null operator, `allow_recreate`
in a v2 directive, `permissions` in a v1 directive, a v2 directive without
`permissions`, or a v1 directive without `allow_recreate`.

The agent must be minted before PUT, including revocation. The owner signs a new
scoped directive for every change within the five-minute `issued_at` window.
Appointment signs the exact checkpoint `H` returned by GET. The attestor checks
its canonical hash, the owner at a fresh snapshot `T`, and the absence of this
NFT's Transfer events in `(H, T]`, with a maximum span of 10,000 blocks. It does
not query historical state at `H`; state pruning does not shorten the signing
window, and no archive RPC is needed.

Revocation uses the ordinary metadata GET and signs `checkpoint: null`; a non-null
checkpoint is rejected with HTTP 400. It skips
the new-anchor and Transfer-log checks while retaining scope, current-owner,
freshness and base-version validation. An ordinary version conflict is HTTP 409.
A superseded checkpoint also returns 409, with
`error.code: 'operator_checkpoint_superseded'` and optional `minimum_block`;
refresh it and explicitly sign again. Never automatically retry or re-sign.
Every successful write, including renewal, a change of permissions or
revocation, retires the current runtime and clears its sandbox mapping. The
appropriate controller must create a new runtime after the update. Owner
settings and credential sets are retained. A grant therefore stays fixed for
the life of a boot.

PUT records checkpoint acceptance bound to the exact proof, signature and grant
version after validating continuity. Later execution checks this admission fact,
one canonical-header lookup and live ownership, without historical state reads.
Acceptance is a stored admission fact, not a new cryptographic proof.
An unavailable header or lagging RPC returns HTTP 503; a mismatched hash rejects
authorization. Clients must not fall back to cached or owner authority on 503,
or automatically retry and re-sign a grant write.

## Lifecycle

The operator signs create/start/stop envelopes with its own wallet. They also
carry a top-level `agentic_id` object with `chain_id`, `contract`, `seal_id` and
`operator_version`. This object is signed but is not part of the provider's
create payload. Only the agent's configured sealed image and inference
credential compatibility fields may appear in an operator's create request.

| Action | Permission |
|---|---|
| Resume (`/start` with a `start` envelope) | `start` |
| Stop | `stop` |
| Create the first sandbox (`/start` or `/retry` with no sandbox on record) | `start` or `recreate` |
| `/reset`, with or without a sandbox on record | `recreate` |
| Replace an existing sandbox (`/start` create, `/retry`) | `recreate` |
| `/retry` | `retry`, plus the create's permission when the retry creates a sandbox |

A retry creates a sandbox when the container stage is failed or stopped, or not
started with no sandbox on record (`retry_creates_sandbox`); the worker applies
the same test. The operator's retry envelope is an operator create envelope, as
for `/reset`. The worker rechecks the create against the grant revision the
envelope binds.

Authorization is checked at acceptance and execution. Boot authority retains the
NFT owner separately from the operator and grant revision. `/provision` keeps the
v3 provider certificate, provider-instance, certified-container-key and boot-proof
checks. Status reports and container credential writebacks also check a delegated
boot's current grant. No key is delivered to the operator wallet.

## Settings, credentials and listings

- `GET` / `POST /settings` accept the operator holding `settings`, with the
  settings message grammar unchanged.
- `GET` / `POST /credentials` accept the operator holding `credentials`, for
  its own set: credential sets are kept per holder (the owner, the operator),
  a write's `CredentialSet` must be signed by the request's signer, and a read
  returns the signer's own set. The owner's read also lists the operator's set
  (`others`).
- `GET /credentials/pending` signed by an operator (`AgenticID.CredentialsPending.v1:<operator>:<ts>`)
  returns the counts of every agent whose current grant names it with
  `credentials`, besides the agents it owns.
- `GET /deployments?operator=<addr>` with `X-Auth-Message: 0GDeployments:<addr>:<ts>`
  signed by `<addr>` (the `?owner=` grammar and 300-second window) returns the
  owner-view rows of every agent whose current grant names `<addr>` with
  `status`, each grant checked against the agent's live owner. Passing both
  `owner` and `operator` is HTTP 400. This listing and the operator's pending
  counts check at most 256 grants, 8 at a time; a row whose check fails is left
  out, and the call answers 503 only when nothing could be listed and a check
  failed on the chain or the database.

The operator's credential set counts only while the current grant names that
operator with `credentials`: `/provision` hands it to the boot (`others`) only
then, the owner's read lists it only then, and an earlier operator's set is
kept but not served. A transfer drops every holder's set.

## Provision

The `/provision` reply carries a top-level, unencrypted
`operator_grant: {"version", "signed_message_b64", "signature"}` when a current,
valid grant names an operator, for an owner's boot as for an operator's; it is
omitted otherwise. The container verifies the owner's signature against the
live owner itself, keeps the grant for the life of the boot and answers the
operator's owner-signed requests from it. A chain outage while checking the
grant is HTTP 503, which sealed retries.

## Cleanup and limits

Grant mutation and retiring the boot are one database transaction. Old sandbox
IDs go to a durable cleanup outbox, including orphan IDs learned when a create
finishes after revocation. The worker retries every 60 seconds. The attestor
needs its existing provider admin permission to delete those old sandboxes; failed
deletions remain queued. Only captured old IDs are cleaned up, not a replacement.
An accepted create's completion rechecks owner, grant and boot generation; the
original request envelope expiring alone does not discard the result.
Dependency failures trigger bounded retries and durable retention of the created
sandbox for later revalidation; only explicit authority or boot-generation
rejection sends that result to cleanup.
The grant's own expiry still prevents binding a create that finishes after it;
the worker does not extend the owner's authorization to finish the operation.
If the database cannot save the accepted result after those retries, the worker
keeps the sandbox and reports its ID for attestor admin intervention; automatic
recovery requires the persisted result.

Live owner checks reject another owner's grant immediately. The signed checkpoint
anchors the grant to an ownership epoch: a delayed Transfer event at or before
block `H` does not revoke a new grant signed against the end of `H`. An indexed
ownership transfer after `H` invalidates it. Revocation after A → B → A depends
on the indexer catching up; live owner checks alone cannot detect that round trip.

Expiry rejects future operator calls and renewal of provisioning/status/writeback
authority; it is not an automatic shutdown timer. Revocation cannot erase an
already-issued agent key from a running container: actual old-instance cleanup
is still required. An operation already sent to the provider, or accepted for
writeback, may finish. This feature adds neither idle scheduling nor wake-on-call
routing, and retains the existing stop/state-persistence semantics.

## Delegation records

One authorization extends the operator mechanism: the owner signs a
delegation record (see [docs/delegations.md](../docs/delegations.md)), and
the holder named in it signs requests. The holder presents the record and the
owner's EIP-712 signature in the `X-Delegation-Record` /
`X-Delegation-Signature` headers beside the ordinary owner-auth signature it
signs itself; a request without record headers answers exactly as in 0.6.3
(the stored grant decides).

- `kind: session` — the owner's own browser key. It acts as the owner on
  `GET`/`POST /settings`, `GET`/`POST /credentials`,
  `GET /credentials/pending`, `GET /deployments?owner=`, and the resume and
  stop lifecycle envelopes, and flows through the owner's boot fence.
- `kind: operator` — another party's wallet, like a 0.6.3 operator, on the
  header-auth routes for the permissions the record lists. Its lifecycle
  envelope routes still work only through a 0.6.3 grant in this release: the
  runtime boot fence is keyed to the grant revision.
- A stored 0.6.3 grant is read through the converter as a `kind: operator`
  record and the same `check_delegation_rules` decides it, so nothing about
  grants changes.

Money and ownership never delegate: `POST /deploy`, `POST /clone`,
`PUT /operator`, `GET`/`POST /credentials/notify` and every contract call
ignore the record headers.

The attestor remembers each record it accepts and exposes the family of
`/delegations` endpoints: `GET /delegations?owner=` (list with states),
`POST /delegations/revoke` (one id; the owner, or the record's own holder),
`POST /delegations/revoke-sessions` (owner-signed: every `session` record
issued before the call is refused, seen or not) and
`GET /delegations/revoked` (the revoked ids and the session cutoff, for the
agents' heartbeat pull). Revocations survive a restart like the rest of the
attestor state. The sandbox-provider grant family sits beside them:
`GET /sandbox-grant?owner=` (the grantee and the owner's current grant),
`POST /sandbox-grant` (relays the owner-signed grant envelope) and
`DELETE /sandbox-grant` (relays the owner-signed revoke), so a console
session can start and stop the owner's agents under the attestor's app
identity (`sandbox_grantee` in `GET /config`).

`ATTESTOR_CONSOLE_ORIGINS` sets the CORS allow-list for console origins
(empty by default = no CORS headers, as before; never credentials, nothing in
cookies) and `GET /config` publishes it as `console_origins`.
