# Owner delegations: the record and the check

[中文](./delegations.zh.md)

One authorization covers both browser sessions and runtime operators. The owner
signs a delegation record; the holder named in it signs requests; one check
answers allow or a named refusal. This file describes the record format, the
check library shared by the attestor (Rust), sealed (Go) and the SDK
(TypeScript), and the attestor routes that accept a record.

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
| `holder` | the address that signs requests under this record (never an agentSeal address, of this agent or of any agent the record's owner holds) |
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

Money, ownership and provisioning never delegate: every AgenticID contract
call (transfer included), `POST /deploy`, `POST /clone`, `POST /reset`,
`POST /retry`, writing authorizations and the notification address stay with
the owner's own signature.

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
1. `holder` is not the target agent's agentSeal address and — at the attestor and at registration — not the agentSeal of any agent the record's owner holds;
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
`revoked`, `missing_permission`, `session_record_required`. The check is
identical in code across the
three languages, in this order. The attestor answers a refused record with the
refusal's name in `error.code`, on every route.

The check has two halves in each implementation. One verifies the signature
(`malformed_record`, `not_owner_signed`: `verify_delegation_signature` in the
attestor and the SDK, `VerifySignature` in sealed); the other applies every
later rule, in the same order, to a record whose signature is already verified
(`check_delegation_rules` / `CheckRules`). The one-call entry points
(`check_delegation`, `Check`, `checkDelegation`) run both halves in order. A
signed record goes through both halves.

## Test vectors

[`delegation-vectors.json`](./delegation-vectors.json) holds the records with
fixed signatures, requests and expected verdicts for every rule above, allowed
cases for both kinds included. Every section and every entry of the file is
named and described below.

The `cases` section pins the rule check: each entry is one fixed record and
one fixed request, with the verdict it must answer.

| name | verdict | what it pins |
|---|---|---|
| `allow_session_all_agents` | allow | a session whose `agents` list is empty authorizes every agent |
| `allow_session_listed_agent` | allow | a session authorizing exactly the one agent it lists |
| `allow_operator_no_expiry` | allow | an operator record needs no `expires_at` |
| `wrong_signer_not_owner_signed` | `not_owner_signed` | the record is not signed by its owner |
| `owner_not_live_owner` | `owner_not_live_owner` | the record's owner is not the live on-chain owner |
| `agent_out_of_scope` | `agent_out_of_scope` | the requested agent is not in the record's list |
| `empty_agents_operator` | `empty_agents_operator` | an operator record must list at least one agent |
| `missing_permission` | `missing_permission` | the request's permission is not in the record |
| `expired` | `expired` | `expires_at` is in the past |
| `revoked` | `revoked` | the record appears in the revoked list |
| `session_beyond_seven_days` | `session_expires_beyond_seven_days` | a session may not outlast seven days |
| `session_without_expiry` | `session_expires_beyond_seven_days` | a session record must carry `expires_at` |
| `holder_is_agent_seal` | `holder_is_agent_seal` | a record's holder must not be the agent seal address |
| `unknown_permission_in_record` | `unknown_permission` | the record names a permission outside the shared table |
| `unknown_permission_requested` | `unknown_permission` | the request names a permission outside the shared table |
| `unknown_kind` | `unknown_kind` | `kind` is neither `session` nor `operator` |
| `signer_not_holder` | `signer_not_holder` | the request's signer is not the record's holder |
| `session_outside_preset` | `unknown_permission` | a session's permission set must stay inside the preset |
| `allow_session_subset_preset` | allow | a session may hold a subset of the preset |
| `session_issued_in_future` | `issued_in_future` | a session issued too far ahead of the attestor's clock |
| `operator_issued_in_future` | `issued_in_future` | the same bound for an operator record |
| `allow_session_issued_at_skew` | allow | a small clock skew stays inside the future bound |
| `allow_operator_full_set` | allow | an operator may hold the complete preset |
| `operator_lists_credentials` | `outside_operator_set` | `credentials` is not an operator permission |
| `operator_lists_credentials_before_future_check` | `outside_operator_set` | the permission check precedes the future-issued check |
| `session_issued_before_owner` | `issued_before_owner` | a session issued before its owner took ownership |
| `operator_issued_before_owner` | `issued_before_owner` | the same for an operator record |
| `allow_issued_at_owner_since` | allow | `issued_at` exactly at the ownership boundary is allowed |
| `owner_not_live_owner_before_issued_before_owner` | `owner_not_live_owner` | the live-owner check precedes the issued-before-owner check |
| `permissions_with_brackets_in_strings` | `unknown_permission` | permission strings with brackets or colons never read as duplicate keys |
| `allow_wrong_eip55_checksum_owner` | allow | only the 20 bytes are checked, not the EIP-55 checksum |

A wrong EIP-55 checksum is accepted, because only its 20 bytes are checked.

The `malformed_records` section pins the record parser: every entry is bytes
each language's parser must refuse as `malformed_record`. A record's numbers
are plain decimal integers, so any other spelling is `malformed_record`, and
odd strings answer `malformed_record` in all three components.

| name | what it pins |
|---|---|
| `agent_id_without_0x` | an agent id without the `0x` prefix |
| `owner_without_0x` | an owner without the `0x` prefix |
| `unknown_field` | a field outside the known set |
| `negative_expires_at` | a negative `expires_at` |
| `timestamps_beyond_the_safe_integer_bound` | timestamps past the safe-integer bound |
| `sixty_five_agents` | more agents than the 64 limit |
| `agent_listed_twice` | one agent listed twice |
| `agents_key_missing` | the `agents` key missing |
| `agents_key_repeated` | the `agents` key repeated |
| `expires_at_decimal` | `expires_at` spelled `1766369800.0` |
| `expires_at_exponent` | `expires_at` spelled `1.7663698e9` |
| `expires_at_negative_zero` | `expires_at` spelled `-0` |
| `issued_at_negative_zero` | `issued_at` spelled `-0` |
| `record_as_array` | the whole record as a JSON array |
| `permission_null` | a `null` inside the `permissions` string array |
| `kind_lone_surrogate` | a lone `\ud800` escape |
| `kind_invalid_utf8` | bytes that are not UTF-8, as `raw_hex` |
| `record_over_8kib` | a record past the 8 KiB size limit, refused before parsing; its vector is a normal record plus the field `pad_spaces: 9000`, which the generator appends as that many spaces |
| `record_base64_trailing_bits` | a record header whose base64 carries non-zero trailing bits |
| `record_header_empty` | a `header` field that is present but empty |

A record is a JSON object: any top-level value whose first non-space byte is
not `{` (an array, a string, a number, a BOM) is refused before serde. A
record is at most 8 KiB decoded, refused before parsing. The
`X-Delegation-Record` header is canonical standard base64: non-zero trailing
bits or missing padding are `malformed_record`, and a header that is present
but empty is `malformed_record` too, on every route that reads it. The
`signature_refusals` section pins the signature parser: the recovery byte is
27, 28, 0 or 1 — anything else is `malformed_record`
(`signature_recovery_byte_37`), and a signature whose `s` is above `n/2` is
`not_owner_signed`, k256's verdict (`signature_high_s`, the n−s twin with the
recovery byte flipped). The `signed_objects` section pins the object rule for
every signed canonical message, not only records (`envelope_as_array`: a
lifecycle envelope canonical written as a JSON array is refused before serde;
`signed_object_formfeed`: the whitespace a first-byte check skips is JSON
whitespace only — space, tab, LF, CR — so a form feed before the object is
refused by the check itself, as serde and the sign socket refuse it too). Each
of its entries also records the attestor's verdict under `expect` and the sign
socket's own answer under `sign_socket`: the socket never signs non-object
bytes and answers 403 `reserved`, so the component that asks the socket knows
its wire too.

The attestor's, sealed's and the SDK's tests all load it, so the three
encodings and the three checks cannot drift. The signing keys are not in the
file: each key is keccak256 of its role label, so the signatures can be
regenerated deterministically.

The `wire` section of the same file pins the attestor's delegation endpoints.
Each route carries its name, the exact `X-Auth-Message` format, the request
body, the response and one fixed signed request made with the vector keys:

| Route | Endpoint | Request signed with |
| --- | --- | --- |
| `list_owner` | `GET /delegations?owner=<owner>` | the owner's auth window |
| `register` | `POST /delegations` | the record's own signature |
| `revoke_owner` | `POST /delegations/revoke` | the owner's auth window |
| `revoke_holder` | `POST /delegations/revoke` | the holder's auth window |
| `revoke_all` | `POST /delegations/revoke-all` | the owner's auth window |
| `revoked` | `GET /delegations/revoked?owner=<owner>&since=<unix>` | the owner's auth window |

The attestor's route tests send
those exact requests, so sealed and the SDK implement against the examples and
a route change without a section change fails the attestor's tests.

## Start and stop from a record

A record-authorized start or stop reaches the sandbox provider under the
attestor's own app identity, billed to the owner, so the holder never needs
the owner's wallet. A start or stop under a record needs the owner's sandbox
grant: the address
`GET /config` publishes as `sandbox_grantee` (the attestor's admin signer;
`null` when the attestor has none) with the owner's grant of the matching
action (`start` for a start, `stop` for a stop). The
console does this for the owner through `POST /sandbox-grant`, relaying the
owner-signed grant envelope; `GET /sandbox-grant?owner=` shows the current
grant, and `DELETE /sandbox-grant` revokes it the same way. The relays take
request-bound envelopes: `POST /sandbox-grant` carries the grant body beside
the envelope (`{"sandbox_envelope": …, "body": "…"}`), the envelope's
`action` is `POST:/api/grants`, its `body_sha256` the hash of that exact body
string, and the body is forwarded to the provider byte for byte;
`DELETE /sandbox-grant` takes only the envelope, whose `action` is
`DELETE:/api/grants/<resource_id>` — the envelope's own string, byte for
byte — and whose `body_sha256` is the hash of zero bytes; both name the
provider and are refused with 400 `request_binding_required` when they carry
a legacy verb action. `GET /sandbox-grant?owner=` is unchanged. Without the
grant a record's `POST /start` or `POST /stop` answers 409
`sandbox_grant_missing` before anything is queued, and a
revoked-between-check-and-call start ends stopped
with one `sandbox_grant_missing` warning — the grant must carry the `start`
action for a start and the `stop` action for a stop, so the owner grants the
app identity both actions to let a record start and stop the agent. The provider accepts the attestor's app identity as an
admin of `/stop`. A refused stop and the heartbeat sweep read the provider's
`state` together with `desired_state` through one provider-view map:
`error`, `build_failed`, `destroyed`, `destroying`, or any state with
desired `destroyed` is Broken; a `started` sandbox is Up; a `started` or
`starting` sandbox whose desired state is `stopped` or `archived` is
Draining; a known non-broken sandbox (a `stopped`, `stopping`, `archived`,
`archiving`, `starting`, `restoring`, `creating`, `pulling_snapshot`,
`pending_build`, `building_snapshot` or `pending` one) with desired
`started` is Starting (still moving toward `started`, including a
`restoring`, `starting`, `pending` or `archived` sandbox);
`starting`, `restoring`, `creating`, `pulling_snapshot`,
`pending_build`, `building_snapshot` and `pending` without a desired
`started` are Up; `stopped`, `stopping`, `archived` and `archiving` are
Down; everything else is Unknown, whatever its desired state is. For a
refused stop: Up or Draining keeps
the row's stage (a Failed row whose sandbox runs becomes Running again),
with `lastProvisionError` "stop refused: <reason>" and a warning; Down marks
Stopped; Broken or missing marks Failed; Starting and Unknown keep the stage
with a warning. The sweep takes every outcome from the same map and stops
the sandbox before it records the row: Broken is
Failed, and deleted (`admin_delete`) only when the provider reports `error`
or `build_failed`; missing is Failed; Down is Stopped; Up and Draining
probe `/healthz`: a probe that fails never deletes the sandbox — a Draining
one (the provider is moving it to `stopped` or `archived`) is recorded
Stopped, and a plain `started` one is marked Failed, each with one
warning unless the agent answers; a container that cannot report
is left alone; Starting keeps the
row's stage, so a sandbox the provider is still moving
toward `started` is not stopped by a stale heartbeat but by the half-hour
start limit, which counts from the first pass that saw the sandbox in a
start state and restarts when the sandbox leaves the start states. If the
stop call itself fails, the row keeps its phase with a warning and the next
pass tries again, so no sandbox is recorded dead while it still bills.
An owner's stop asks the provider first, so a Stopped or Failed row whose
sandbox the provider still reports running is stopped and the row records
the result. A resume that never comes up ends Stopped with
`resume_not_started`, so a plain start can try again; a container that does
come up while the row is Submitted still reports.
A sandbox is never destroyed for being slow.
Owner-signed requests and the v1 operator
(`AgenticID.Operator.v1`) relay the owner's or the operator's envelope as
before and never consult the grant. Every envelope the attestor signs with
its own app identity — the record-authorized start and stop, the admin
deletes and every other `HttpSandbox` call — is request-bound
the same way: `action` is the exact `METHOD:path[?query]` sent and
`body_sha256` the hash of the exact body bytes (of zero bytes when there is
no body). A record-signed start or stop envelope is fresh for at most 300
seconds and carries a non-empty nonce, used once and at most 128 characters
long.

The boot fence has one authority for records: the owner. A record's start or
stop speaks for the owner and never names an operator's sandbox; a sandbox
whose boot names an operator is recreated by that operator, not by a record.
A timestamp beyond 9007199254740991 (2^53-1, the JSON safe-integer bound) is
part of `malformed_records`: no parser accepts one and the arithmetic is
checked everywhere (`record_timestamp_max` in the shared table and the
vectors file).

## On the wire (the attestor)

The holder signs the request itself exactly as the owner does — the same
`X-Auth-Message` / `X-Auth-Signature` headers or sandbox envelope — and
presents the record beside it: `X-Delegation-Record` (base64 of the record's
JSON) and `X-Delegation-Signature` (0x-hex, the owner's EIP-712 signature over
the record). Owner-signed requests are unchanged; a route that carries no
record headers accepts only the owner (the v1 operator's envelope on the
lifecycle routes, as in v0.6.2).

| Attestor route | Permission | owner | `session` record | `operator` record | v1 operator |
|---|---|---|---|---|---|
| `GET` / `POST /settings` | `settings` | yes | yes | yes | no |
| `GET` / `POST /credentials`, `GET /credentials/pending` | `credentials` | yes | yes | no | no |
| `GET /credentials/notify` | `status` | yes | yes | no | no |
| `POST /credentials/notify` | — (owner's own signature) | yes | no | no | no |
| `GET /deployments?owner=` | `status` | yes | yes | yes | no |
| `POST /start` (`action=start`, resume), `POST /stop` | `start` / `stop` | yes | yes | yes | v0.6.2 |
| `POST /start` (`action=create`), `POST /reset`, `POST /retry` | — (owner's own signature) | yes | no | no | v0.6.2 |
| `GET /delegations` | `status` | yes | yes | no | no |
| `POST /delegations/revoke-all` | — (owner's own signature) | yes | no | no | no |
| `POST /delegations` (registration) | the record's own signature | | | | |
| `POST /delegations/revoke` | — | yes | its own record | its own record | no |
| `GET /delegations/revoked` | none (public ids and cutoff) | yes | yes | yes | — |

Money and ownership never accept a record: `POST /deploy`, `POST /clone`,
`PUT /operator`, `POST /credentials/notify`, `POST /retry` and every
AgenticID contract call ignore the delegation headers. A record's holder
signs only `POST /start` (resume) and `POST /stop`; create, recreate and
retry provisioning stay with the owner's own signature; `POST /retry` is
owner-only and accepts no other signer's envelope.

The attestor remembers every record it accepts (owner, holder, kind, agents,
permissions, `issued_at`, `expires_at`, `id`, first and last seen, its
signature) and revocations in its own tables, like the rest of its state.
`last_seen` moves at most once every five minutes per record. The listing
routes judge rows by the owner and ownership time the indexer keeps current —
no per-row chain read — while the action routes (start, stop, settings,
credentials writes) still read the live owner from the chain.
`GET /credentials/pending` on the owner path reads that indexed owner the
same way, so for the seconds until the indexer observes a sale a seller still
sees a sold agent's pending counts.
`GET /delegations?owner=0x…` lists them with their state (`active`,
`expired`, `revoked`), owner-signed or signed by the holder of a `session`
record listing `status`.

`POST /delegations` registers a record the attestor has not seen yet, so a
holder can use before its first request: the body is
`{"record": <the record's wire JSON>, "signature": "0x…"}` — the owner's
EIP-712 signature over the record — with no auth headers. It is accepted
when the signature recovers to the record's owner and the rules that need no
request hold (well formed, kind, non-empty `agents` for `operator`, the
session preset, `operator_allowed`, the session 7-day cap, `issued_at` at
most `now + 300`), and when that owner is the live owner of every listed
agent — or, for a `session` record with empty `agents`, owns at least one
deployment. The answer is the stored row exactly as one row of
`GET /delegations`, and registering the same `id` again answers the same
row. Registration is refused with 400 for a record that has expired, and
with 403
`owner_has_no_deployment` when a `session` record lists no agents and its
owner holds no deployment. The owner's cap counts every stored row — a
registration, a record first seen on another route, a tombstone — and is
checked and inserted atomically; at 500 the registration and a tombstone
answer 429 `too_many_records`, and every other route refuses such a record
with 429 `too_many_records` as well: a record the attestor has not stored
cannot act, and every record that ever acted stays stored and revocable.
Rows whose record expired more than 7 days ago are pruned before every count
of the cap, so
the cap counts recent rows; a revoked record that never expires stays.

`POST /delegations/revoke` revokes one id, owner-signed, or signed by that
record's own holder with the record's headers (a holder may revoke itself;
revoking a record stored under another owner answers 401). A revoke of an
unseen id stores a tombstone row for it under the signing owner, so the id
is refused if it is ever presented; a tombstone needs its owner to hold a
deployment and answers 403 `owner_has_no_deployment` otherwise, and 429
`too_many_records` at the cap. A holder's revoke stores the presented record
only when its owner holds a deployment. Tombstones appear in
`GET /delegations/revoked`, never in the owner's listing, which shows only
records the attestor has seen.
`POST /delegations/revoke-all` is owner-signed (`{"owner", "kind"}`, `kind`
`session` or `operator`) and revokes by id every stored record of that kind of
that owner the attestor has seen, beside the cutoff that refuses every record of
that kind issued before the call, seen or not; its timestamp must be strictly
later than the last `revoke-all` request accepted for that owner and kind
(the watermark is kept per owner and per kind, across a restart), so a
captured request cannot be replayed to sign the owner out again, and a replay
names its kind.
`GET /delegations/revoked?owner=&since=` returns the revoked ids,
`session_cutoff` and `operator_cutoff` (each null until that kind's
`revoke-all` is accepted) and `as_of` (the attestor's clock when it read them)
for sealed's pull, which it repeats every 60 seconds; the next pull asks from
`as_of` minus 60 seconds, so a revocation written while the answer travels is
not missed. Sealed answers 503 `revocations_stale` — and refuses every record —
when its last successful pull is older than 5 minutes. Revocations and the
cutoffs survive a restart.

The messages are EIP-191 with a 300-second window: 
`0GDelegations:<chainId>:<contract>:<owner>:<ts>` (listing),
`0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<ts>` (revoke one),
`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<ts>` (revoke a
kind, `kind` `session` or `operator`).
`<chainId>` is the chain's decimal id and `<contract>` the AgenticID address,
lower-case, as the attestor serves them; a message naming any other chain or
contract is refused, so a signature made for one network cannot be replayed on
another. `0GDeployments:<owner>:<ts>` is v0.6.2's and does not change.

`POST /provision` answers a second owner fact beside the boot: `owner_since`,
the unix time the live owner acquired the agent, 0 when it was never
transferred, and null while the transfer block cannot be read. Sealed
refuses every record for that agent while it is null rather than risk one
issued under a previous owner. Sealed refreshes it from every revocation
pull instead: `GET /delegations/revoked` takes an optional
`seal=<sealId>`, and with it the answer carries that agent's
`owner_since` (0 when the agent never changed hands, null when it cannot be
read now). While `owner_since` is null, sealed refuses every record for that
agent rather than risk one issued under a previous owner.

Known limit, deliberate: a record its signer dated in the future is refused
(`issued_in_future`) until that date arrives, and a `revoke-all` signed
earlier does not end it — the cutoff keeps what the caller claims about the
`revoke-all` moment, which can predate a future-dated record. Revoking it by
id does end it.

## Browser origins (CORS)

`ATTESTOR_CONSOLE_ORIGINS` lists the console origins the attestor answers
cross-origin (comma-separated, default empty = no CORS headers, as before).
An allowed origin gets `Access-Control-Allow-Origin` with exactly that origin,
the methods `GET`, `POST`, `PUT` and `DELETE`, and the headers the SDK sends
(`X-Auth-Message`, `X-Auth-Signature`, `X-Delegation-Record`,
`X-Delegation-Signature`, `X-Agentic-Client`, `Content-Type`), and preflights
for the routes above are answered. Credentials
are never allowed and nothing is read from cookies. `console_origins` is the
attestor's own allow-list — each deployment answers for its own origins, and
no other component is expected to adopt it.

## Browser login and the wire (SDK side)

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
(`revoke` this device, `revoke-all` with `kind` everywhere) are what bound the
damage. That is why the console itself must serve a strict
`Content-Security-Policy` and why the login is refused for money and
ownership, which always ask the wallet.

The attestor routes the SDK calls:

- `GET /delegations?owner=<address>` — records the attestor has seen: each
  row is the record's own fields (owner, holder, kind, agents, permissions,
  `issued_at`, `expires_at`, `id`) plus `state` (`active`, `expired`,
  `revoked`), `revoked_at`, `first_seen` and `last_seen`; signed like every
  owner request (`0GDelegations:<chainId>:<contract>:<owner>:<unix>`), the holder under a login.
- `POST /delegations/revoke` — `{"owner": …, "id": …}`; the message is
  `0GDelegationRevoke:<chainId>:<contract>:<owner>:<id>:<unix>`, signed by the
  owner, or by that record's own holder with the record's headers — and
  `<owner>` is the record's owner even then, never the signer's address.
- `POST /delegations/revoke-all` — owner-signed
  (`0GDelegationRevokeAll:<chainId>:<contract>:<owner>:<kind>:<unix>`); every
  record of that `kind` issued before now is refused.
- `GET /delegations/revoked?owner=<address>&since=<unix>` completes the
  attestor side.

The SDK also reads `GET /delegations/revoked?owner=&since=`
(`ag.delegations.revoked(since)`).

Sign-out this device is a holder-signed revoke of the login's own record and
then forgetting the key; sign-out everywhere is the wallet-signed
`revoke-all` (and forgetting this device's key with it). `ag.delegations`
exposes `list`, `revoke` and `revokeAll`.