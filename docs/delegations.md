# Owner delegations: the record and the check

[中文](./delegations.zh.md)

One authorization covers both browser sessions and runtime operators. The owner
signs a delegation record; the holder named in it signs requests; one check
answers allow or a named refusal. Deployed later as PRs of the 0.6.3+
"one authorization" design: this file describes the record format and the check
library shared by the attestor (Rust), sealed (Go) and the SDK (TypeScript).

## The record

EIP-712 typed data, domain name `AgenticID.Delegation`, version `1`, chainId and
verifyingContract of the AgenticID deployment. Wallets show it readably:

```
Delegation(address owner, address holder, string kind, bytes32[] agents,
           string[] permissions, uint64 expiresAt, uint64 issuedAt, bytes32 id)
```

| Field | Meaning |
|---|---|
| `owner` | the signer; for an agent to accept the record, `owner` must be that agent's live on-chain owner at check time |
| `holder` | the address that signs requests under this record (never an agentSeal address) |
| `kind` | `session` or `operator` |
| `agents` | seal ids the record covers; empty = every agent `owner` owns at check time (`session` only) |
| `permissions` | names from [`delegation-permissions.json`](./delegation-permissions.json) |
| `expires_at` | unix seconds; `session` = at most `issued_at` + 7 days; `operator` 0 = no limit |
| `issued_at` | unix seconds |
| `id` | 32 random bytes chosen by the creator; revocation names it |

The `session` kind is the owner's own browser key: it acts as the owner and
always carries the fixed preset (`status`, `session`, `logs`, `settings`,
`credentials`, `merge`, `start`, `stop`; the `delegations.session_preset` list in
the shared table). The `operator` kind is a platform's or another person's key
acting for the owner on the listed agents, with permissions taken only from
`delegations.operator_allowed` (`start`, `stop`, `status`, `session`, `logs`,
`settings`, `merge`): an operator record never carries `credentials`.

Money and ownership never delegate: every AgenticID contract call (transfer
included), `POST /clone`, writing authorizations and the notification address
stay with the owner's own signature.

## The check

One pure function per language (`check_delegation` in
`attestor/crates/shared/src/auth/delegation.rs`, `Check` in
`sealed/internal/delegation`, `checkDelegation` in the SDK): no network or chain
access inside, the live owner is passed in by the caller, revocation is a
lookup. Its inputs: the record, its 65-byte signature, the request signer, the
target agent's seal id and agentSeal address, the live owner, `owner_since`
(the unix time the live owner acquired the agent; 0 when it was never
transferred), the action's permission name, the current time, the EIP-712
domain, and a revoked-id lookup.
A request signed by `holder` is allowed when every rule holds:

1. the record is well formed;
1. the EIP-712 signature recovers to `owner`;
1. `holder` is not the agent's agentSeal address;
1. `kind` is `session` or `operator`;
1. `agents` is non-empty for `operator`;
1. the target agent is listed when `agents` is non-empty;
1. every permission name (the record's and the request's) is in the shared table;
1. a `session` record lists only permissions from the session preset (a subset is fine);
1. an `operator` record lists only permissions from `operator_allowed`;
1. a `session` record expires within 7 days of its `issued_at` and never lacks an expiry;
1. `issued_at` is at most `now + 300` seconds (clock skew), both kinds;
1. `owner` is the live owner passed in;
1. `issued_at` is not before `owner_since` (a record signed before the agent last changed hands never applies again);
1. the request signer is `holder`;
1. `now < expires_at` (expires 0 = no limit, `operator` only);
1. `id` is not revoked;
1. the requested permission is listed.

The first failing rule names the refusal: `malformed_record`,
`not_owner_signed`, `holder_is_agent_seal`, `unknown_kind`,
`empty_agents_operator`, `agent_out_of_scope`, `unknown_permission`,
`outside_session_preset`, `outside_operator_set`,
`session_expires_beyond_seven_days`, `issued_in_future`,
`owner_not_live_owner`, `issued_before_owner`, `signer_not_holder`, `expired`,
`revoked`, `missing_permission`. The check is identical in code across the
three languages, in this order.

The check has two halves in each implementation. One verifies the signature
(`malformed_record`, `not_owner_signed`: `verify_delegation_signature` in the
attestor and the SDK, `VerifySignature` in sealed); the other applies every
later rule, in the same order, to a record whose signature is already verified
(`check_delegation_rules` / `CheckRules`). The one-call entry points
(`check_delegation`, `Check`, `checkDelegation`) run both halves in order. A
signed record goes through both; a converted 0.6.3 grant goes through the
grant's own 0.6.3 verification and then straight into the rules half, so an
old grant never needs a new delegation signature.

## Test vectors

[`delegation-vectors.json`](./delegation-vectors.json) holds the records with
fixed signatures, requests and expected verdicts for every rule above (allowed
cases for both kinds included), plus a `malformed_records` list (agent id
without `0x`, owner without `0x`, unknown field, negative `expires_at`,
timestamps beyond the safe-integer bound) that every language's parser must
refuse. The attestor's, sealed's and the SDK's
tests all load it, so the three encodings and the three checks cannot drift.
The signing keys are not in the file: each key is keccak256 of its role label,
so the signatures can be regenerated deterministically.

The `wire` section of the same file pins the attestor's delegation endpoints:
for `GET /delegations`, owner-signed and holder-signed `POST /delegations/revoke`,
`POST /delegations/revoke-all` and `GET /delegations/revoked`, the exact
`X-Auth-Message` format, the request body, the response and one fixed signed
request per route made with the vector keys. The attestor's route tests send
those exact requests, so sealed and the SDK implement against the examples and
a route change without a section change fails the attestor's tests.

## Start and stop from a session

A session start or stop reaches the sandbox provider under the attestor's
own app identity, so the holder never needs the owner's wallet. The owner
enables this once at the provider: a grant of `start` and `stop` to the
address `GET /config` publishes as `sandbox_grantee` (the attestor's admin
signer; `null` when the attestor has none). The console does this for the
owner through `POST /sandbox-grant`, relaying the owner-signed grant
envelope; `GET /sandbox-grant?owner=` shows the current grant, and
`DELETE /sandbox-grant` revokes it the same way.

With the grant, a session record's `POST /start` and `POST /stop` are
accepted and run as the attestor, billed to the owner. Without it they
answer 409 `sandbox_grant_missing` before anything is queued, and if the
owner revokes between the API check and the worker's call, the start ends
stopped and the stop leaves the agent running, with one
`sandbox_grant_missing` warning in each case. Owner-signed and
operator-grant requests are unchanged: they relay the owner's or the
operator's envelope as before and never consult the grant.

## Reading a 0.6.3 operator grant

A stored `AgenticID.Operator.v2` grant directive reads as a `kind: operator`
record for its one agent — same owner, holder = the operator, the directive's
seal id in `agents`, its permission names, `expires_at` and `issued_at`, and
`id` = keccak256 of the exact directive bytes. No owner re-signs anything, and
how 0.6.3 grants are written and served is unchanged. The grant's own 0.6.3
signature verification accepts it; the rules half of the check then decides
the request (the vector file pins one `allow` and one `missing_permission`
outcome through that path).

Handling on the wire follows.
A timestamp beyond 9007199254740991 (2^53-1, the JSON safe-integer bound) is
part of `malformed_records`: `issued_at` near i64::MAX overflowed
`issued_at + 7 days` inside the rules, so no parser accepts one and the
arithmetic is checked everywhere (`record_timestamp_max` in the shared table
and the vectors file).

## On the wire (the attestor)

The holder signs the request itself exactly as the owner does — the same
`X-Auth-Message` / `X-Auth-Signature` headers or sandbox envelope — and
presents the record beside it: `X-Delegation-Record` (base64 of the record's
JSON) and `X-Delegation-Signature` (0x-hex, the owner's EIP-712 signature over
the record). Owner-signed requests are unchanged, and a route that carries no
record headers answers exactly as it did in 0.6.3 (the stored grant decides).

| Attestor route | Permission | owner | session | operator (record) | operator (0.6.3 grant) |
|---|---|---|---|---|---|
| `GET` / `POST /settings` | `settings` | yes | yes | yes | yes |
| `GET` / `POST /credentials` | `credentials` | yes | yes | yes | yes |
| `GET /credentials/pending` | `credentials` | yes | yes | yes | yes |
| `GET /deployments?owner=` | `status` | yes | yes | yes | — |
| `POST /start` (`action=start`, resume) | `start` | yes | yes | no | yes |
| `POST /stop` | `stop` | yes | yes | no | yes |
| `POST /start` (`action=create`), `POST /reset`, `POST /retry` | `recreate`/`retry` | yes | no | no | yes |
| `GET /delegations` (listing), `POST /delegations/revoke-all` | `status` | yes | yes | no | no |
| `POST /delegations/revoke` | — | yes | its own record | its own record | — |
| `GET /delegations/revoked` | none (public ids and cutoff) | yes | yes | yes | — |

Money and ownership never accept a record: `POST /deploy`, `POST /clone`,
`PUT /operator`, `GET`/`POST /credentials/notify` and every AgenticID contract
call ignore the delegation headers. A `session` record's holder acts as the
owner and flows through the owner's boot fence; an `operator`-kind record is
not accepted on the lifecycle envelope routes in this release (the runtime
boot fence is keyed to the 0.6.3 grant revision), so provisioning stays with
the owner's own signature or a 0.6.3 grant.

The attestor remembers every record it accepts (owner, holder, kind, agents,
permissions, `issued_at`, `expires_at`, `id`, first and last seen, its
signature) and revocations in its own tables, like the rest of its state.
`GET /delegations?owner=0x…` lists them with their state (`active`,
`expired`, `revoked`), owner-signed or signed by a holder whose record lists
`status`. `POST /delegations/revoke` revokes one id, owner-signed, or signed
by that record's own holder (a holder may revoke itself; revoking another
record needs the owner). `POST /delegations/revoke-all` is
owner-signed and refuses every `session` record of that owner issued before
the call, seen or not; its timestamp must be strictly later than the last
`revoke-all` request accepted for that owner (also kept across a
restart), so a captured request cannot be replayed to sign the owner out
again. `GET /delegations/revoked?owner=&since=` returns the
revoked ids, the session cutoff and `as_of` (the attestor's clock when it read
them) for the heartbeat pull; the next pull asks from `as_of` minus 60 seconds,
so a revocation written while the answer travels is not missed. Revocations
and the cutoff survive a restart.

The messages are EIP-191 with a 300-second window, each naming the chain and
the AgenticID contract after the tag: `0GDelegations:<chainId>:<contract>:<owner>:<ts>`
(listing), `0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<ts>` (revoke),
`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<ts>` (revoke a kind,
sent to `POST /delegations/revoke-all` with `{"owner","kind"}`, `kind` `session`
or `operator`). `<chainId>` is decimal, `<contract>` lower-case `0x`.

## Browser origins (CORS)

`ATTESTOR_CONSOLE_ORIGINS` lists the console origins the attestor answers
cross-origin (comma-separated, default empty = no CORS headers, as before).
An allowed origin gets `Access-Control-Allow-Origin` with exactly that origin,
the methods `GET`, `POST`, `PUT` and `DELETE`, and the headers the SDK sends
(`X-Auth-Message`, `X-Auth-Signature`, `X-Delegation-Record`,
`X-Delegation-Signature`, `X-Agentic-Client`, `Content-Type`), and preflights
for the routes above are answered. Credentials
are never allowed and nothing is read from cookies. `GET /config` publishes
the list as `console_origins` so sealed can adopt the same allow-list (PR 3).

## Browser login and the wire (SDK side, PR 4 of the design)

The SDK ships the browser half. A login is made with
`createSessionLogin` (`@0gfoundation/0g-agentdna/browser`): it generates a
holder key in the browser, builds the `session` record (every agent the owner
owns, the session preset, expiry within 7 days, a random `id`), asks the
wallet for ONE EIP-712 signature over it (EIP-1193 `eth_signTypedData_v4` or a
viem wallet client), and returns the record, the signature and the holder
account. A duration over 7 days or a permission outside the preset is refused
before the wallet is asked. The console keeps `{record, signature, holderKey}`
in a `LoginStore` (localStorage or in-memory); the holder key never leaves the
browser.

`new AgentDNA({ ..., delegation: { record, signature, holderKey } })` then
signs every day-to-day request exactly as an owner request is signed today —
the same `X-Auth-Message` / `X-Auth-Signature` headers, or the sandbox
envelope for lifecycle routes — but by the holder, and every such request
carries two more headers: `X-Delegation-Record` (base64 of the record's JSON
wire form) and `X-Delegation-Signature` (the owner's 65-byte EIP-712
signature over it). Status, chat, tasks, files, approvals, settings, start
and stop all run through the login; "my agents" lists the record's owner.
Money and ownership never go through a record: chain calls, deploy/clone,
writing operator authorizations and the provider registry keep asking the
wallet (they refuse while only a login is held).

A browser login is a key in the console origin's storage. Any script running
on that origin — the console's own bundle, an injected dependency, anything
that got script execution there — can read it from localStorage and use the
login until it expires or is revoked. The 7-day expiry cap and sign-out
(`revoke` this device, `revoke-all` everywhere) are what bound the
damage. That is why the console itself must serve a strict
`Content-Security-Policy` and why the login is refused for money and
ownership, which always ask the wallet.

The attestor routes the SDK calls (the attestor side is PR 2):

- `GET /delegations?owner=<address>` — records the attestor has seen: each
  row is the record's own fields (owner, holder, kind, agents, permissions,
  `issued_at`, `expires_at`, `id`) plus `state` (`active`, `expired`,
  `revoked`), `revoked_at`, `first_seen` and `last_seen`; signed like every
  owner request (`0GDelegations:<chainId>:<contract>:<owner>:<unix>`), the holder under a login.
- `POST /delegations/revoke` — `{"owner": …, "id": …}`; the message is
  `0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<unix>`, signed by the owner, or by that
  record's own holder with the record's headers — and `<owner>` is the
  record's owner even then, never the signer's address.
- `POST /delegations/revoke-all` — `{"owner": …, "kind": …}` (session or
  operator), owner-signed
  (`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<unix>`); every
  record of that kind issued before now is refused.
- `GET /delegations/revoked?owner=<address>&since=<unix>` and
  `console_origins` in `GET /config` complete the attestor side.

The SDK also reads `GET /delegations/revoked?owner=&since=` — the answer also
carries `operator_cutoff` beside `session_cutoff`, and, with `seal=`, the
`owner_since` of that seal — `ag.delegations.revoked(since, sealId)`, with
`console_origins` from `GET /config` exposed in the SDK's config type.

Sign-out this device is a holder-signed revoke of the login's own record and
then forgetting the key; sign-out everywhere is the wallet-signed
`revoke-all` (and forgetting this device's key with it). `ag.delegations`
exposes `list`, `revoke` and `revokeAll({ kind })`.