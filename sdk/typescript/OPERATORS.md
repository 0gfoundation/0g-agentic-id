# Runtime operators

[中文](./OPERATORS.zh.md)

The NFT owner can appoint one agent-scoped operator to provide and pay for its
sandbox and to act on the agent with the permissions the owner grants. The
operator creates the sandbox with its own wallet, funds its own provider
balance, acknowledges the provider and signs exactly what the owner would sign:
the same sandbox envelopes, `X-Auth-Message` headers and EIP-712 documents.
With one grant the owner can let an operator wake the agent when a task
arrives, drive the task and stop the sandbox afterwards, without signing
anything further. With every permission the operator does off-chain what the
owner does with the agent, except take the owner's credentials: it can have the
agent use them, never read, change or approve the reveal of them. The NFT,
cloning, the operator grant itself, the owner's notification address and every
contract call remain the owner's. No sandbox protocol change, NFT approval or
global administrator role is required.

## Permissions

The owner signs an explicit list. Each name opens the routes below; the shared
table [`docs/delegation-permissions.json`](../../docs/delegation-permissions.json)
is the source the attestor, sealed and this SDK each test against.

| Permission | Attestor | Agent container (`/_seal/*` tag or signed document) |
|---|---|---|
| `start` | `POST /start` (resume, and first provision) | |
| `stop` | `POST /stop` | |
| `recreate` | `POST /reset`; a `/retry` that recreates an existing sandbox | |
| `retry` | `POST /retry` | |
| `status` | `GET /deployments?operator=` | |
| `session` | | `0GSealAuth` (the harness token for chat, tasks and sessions), `0GSealClaim`, `0GSealClear`, `0GSealCompact`, `0GSealRestart` |
| `logs` | | `0GSealLog`, `0GSealSignatures` |
| `settings` | `GET` / `POST /settings` | `0GSealSettings` |
| `credentials` | `GET` / `POST /credentials`, `GET /credentials/pending`, for its own set | `CredentialSet`, `Approval`, `0GSealCredentials`, `0GSealCredAudit`, `0GSealCredBrowser`, `0GSealCredDisconnect`, `0GSealCredLogin`, `0GSealCredPending`, `0GSealCredDecide`, for its own entries |
| `merge` | | `0GSealMerge` |

`session` gives the operator the owner's harness token, the same one the owner
gets: inside the agent the operator acts as the owner, approving skill
proposals (plugin code included) and writing memory the agent keeps as the
owner's.

`credentials` lets the operator give the agent keys of its own (web logins
excepted, which stay the owner's): a credential set it signs beside the
owner's, which only it can change. The operator never
reads, changes, approves the reveal of or refers to the owner's entries
([Credential sets and values](#credential-sets-and-values)).

Never delegable: `PUT /operator`, `POST /clone` and every AgenticID contract
call, transfer included. These are not on the list, so no grant can carry them.
`credentials.setNotifyAddress` sets the signing wallet's own address: an
operator registers its own and, beside the owner, is emailed what it can act
on: the agent's pending credential requests while its grant lists
`credentials` (the agent's count, the owner's requests included), its own
credentials a week before they expire, and releases that ask to move the agent
while its grant lists `recreate`.

The SDK exports the names as `OPERATOR_PERMISSIONS`. What is signed is the
list written out, in table order. There is no wildcard. An unknown name, a duplicate or an empty list is
refused before anything is signed, and the attestor refuses it with HTTP 400.
Without `permissions`, a grant lists `start` and `stop`, plus `recreate` with
`allowRecreate: true`.

## Owner setup and operator hosting

```ts
import { AgentDNA } from '@0gfoundation/0g-agentdna';
import { parseEther } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

const owner = await AgentDNA.fromAttestor(attestorUrl, { account: ownerKey });
const operatorAccount = privateKeyToAccount(operatorKey);
const operator = await AgentDNA.fromAttestor(attestorUrl, { account: operatorAccount });

const ownerAck = await owner.ack();
if (ownerAck) await owner.waitForTransaction(ownerAck);
const { sealId, agentId } = await owner.agent.deploy(
  { name: 'Sage', description: 'a hosted agent' }, { wait: 'minted' },
);

// The owner configures the model and its key (or grants `settings`; with `credentials` the operator can bring its own key).
const { version } = await owner.agent.getSettings(sealId);
await owner.agent.setSettings(sealId, { provider: '0g-compute', model: modelName }, { baseVersion: version });
await owner.credentials.setModelKey(sealId, '0g-compute', inferenceKey, { push: false });
await owner.agent.setOperator(sealId, operatorAccount.address, {
  permissions: ['start', 'stop', 'recreate', 'retry', 'status', 'session'],
});

// The operator supplies compute, using its own acknowledgement and balance.
const operatorAck = await operator.ack();
if (operatorAck) await operator.waitForTransaction(operatorAck);
await operator.waitForTransaction(await operator.deposit({ amountWei: parseEther('0.5') }));
await operator.credentials.setNotifyAddress('ops@example.org'); // emailed about what it can act on
await operator.agent.start(sealId); // first provision; uses the owner's stored settings and credentials
const agent = await operator.agent.client(agentId); // `session`: the operator signs /_seal/auth and gets the agent's owner token
await agent.chat?.([{ role: 'user', content: 'the task' }]);
await operator.agent.stop(sealId);
await operator.agent.start(sealId); // resumes the current sandbox
```

An `AgentDNA` on the operator's wallet calls the owner methods its grant
permits, with no other change: `start`, `stop`, `reset` and `retry`;
`getSettings` / `setSettings` and `pushSettingsToContainer`; the
`credentials` API on its own set, including `approveOnce`, `deny` and
`pendingCounts`; and
`client()` / `authenticate()`, chat, tasks, sessions, claim, clear, compact,
restart, logs and merge on the agent. The SDK refuses a lifecycle call or a
retry before signing when the grant `getOperator` reports lacks its
permission; every other call goes out signed, and the attestor or the agent
decides. `listOperatedDeployments()` signs `0GDeployments:<operator>:<ts>`
and returns, as owner-tier rows, every agent whose current grant names the
wallet with `status`, and refuses a reply whose rows lack the owner-view
fields (an attestor without `?operator=`). `credentials.pendingCounts()` signed
by an operator also counts the agents whose grant names it with `credentials`.

Mint-only deploy does not require the owner's wallet to hold a prepaid sandbox
balance. One-shot `deploy({ ..., sandbox })` retains its owner-funded behavior;
operator hosting starts from an owner-minted identity.

`start(sealId)` resolves the current sandbox ID. An existing mapping means resume,
even when the runtime is not ready or reports offline; `NOT_RESUMABLE` is surfaced
to the caller, without an implicit reset or another paid create. Only an empty
mapping selects first provision. `start(sealId, sandboxId)` still selects an
explicit sandbox, and `stop(sealId)` can also resolve its ID automatically.

Operator start/reset/retry accept compute options such as `sealedImage` or
`framework`, subject to the attestor's checks. A model key given as `apiKey` or
`sealedModelKey` goes into the operator's own credential set, which needs
`credentials`; without it the call is refused before anything is signed. A
key sent with the request only (`keepStoredModelKey`) writes no set. An
operator stores the default settings a start or reset would seed only with
`settings`. The operator cannot see the owner's set, so a create without a key
of its own is never refused client-side for a missing key; the attestor and
the agent decide.

## Credential sets and values

Credential sets are kept per holder ([`sealed/CREDENTIALS.md`](../../sealed/CREDENTIALS.md),
Holders): the owner's, and the operator's own while its grant lists
`credentials`. Each wallet reads and writes only its own set. `get` takes the
stored set only when this wallet signed it, owner and operator alike;
otherwise it throws `CredentialsUnverifiedError` and nothing is written. Every
value is sealed with this wallet's address as its holder (`owner` in the
plaintext), and the agent opens a value only in its holder's set, so one
side's ciphertext does not work in the other's set. A model key sealed
elsewhere (`credentials.sealModelKey`, `sealApiKey`) takes the holder it is
for (`holder`, the owner by default). Anti-rollback marks are kept per agent
and holder (`credentialMarks`). Web logins are the owner's alone: an operator's
write refuses a new or changed one before anything is written, and leaves out
one already in its set, saying so in `notice`.

For the owner, `get` also returns `others`: the operator's set while the
current grant names it with `credentials`, read only. Each is marked
`verified` when its EIP-712 signature recovers to its holder and its
definitions and values match their hashes, and carries `why` otherwise. Where
the owner's set has an entry of the same name, the agent uses the owner's. The
CLI's `cred ls` shows it as a "held by 0x…" section.

## Grant scope and updates

`getOperator(sealId)` returns public routing metadata: `owner`, `operator`,
`version`, `permissions` (the effective list; `[]` without an operator),
`allowRecreate` (whether the list contains `recreate`), `expiresAt`, `grant` and
normally `checkpoint: null`. From an attestor without permission lists,
`permissions` follows from `allow_recreate`; names this SDK does not know are
left out. The attestor applies its grant check to this read (a grant whose
checkpoint is no longer canonical shows no operator), but it requests no fresh
block anchor or historical owner; it is not proof that a request will be
authorized. The API,
the worker and the agent verify authority independently. Before mint, it
reports the deployment owner with no operator; existing owner stop/reset/retry
requests remain available, but operator grant writes require a minted agent.

```ts
const grant = await owner.agent.getOperator(sealId);
await owner.agent.setOperator(sealId, operatorAccount.address, {
  baseVersion: grant.version, // optional; omitted means read before signing
  expiresAt: Math.floor(Date.now() / 1000) + 86400, // omitted/0: until replaced or revoked
  permissions: ['start', 'stop', 'recreate', 'session', 'logs'],
});
await operator.agent.start(sealId); // grant updates retire the previous runtime
await operator.agent.reset(sealId); // replacing an existing runtime requires recreate
await owner.agent.revokeOperator(sealId);
```

`setOperator` signs an `AgenticID.Operator.v2` directive, the exact JSON bytes
under EIP-191, in this field order: `domain`, `chain_id`, `contract`, `seal_id`,
`owner`, `base_version`, `operator`, `permissions`, `expires_at`, `issued_at`,
`checkpoint`. `revokeOperator` signs `operator: null`, `permissions: []` and
`checkpoint: null`. The attestor and the agent read an `AgenticID.Operator.v1`
grant (with `allow_recreate`) as `start` and `stop`, plus `recreate` when
`allow_recreate` is true. Against an attestor whose `GET /operator` reports no
`permissions`, `setOperator` signs a v1 grant when the list is `start`/`stop`
or `start`/`stop`/`recreate` (and `revokeOperator` a v1 revocation), and
refuses any other list before signing.

Every successful grant write, including renewal, replacement and revocation,
retires the current runtime, clears its sandbox mapping and schedules old-sandbox
cleanup through a persisted outbox. A new operator cannot assume control of the
previous operator's sandbox or balance. Provision again after an update. A boot
keeps the grant it started with: the agent verifies the owner's signature on it
against the live on-chain owner and never refreshes it during the boot. The
operator's credential set and its approvals count only while the current grant
names that operator with `credentials`; once it is replaced or revoked, the
operator's keys leave with it and the owner's stay.

Writes compare the signed base version. A competing write raises
`OperatorConflictError`. A superseded ownership checkpoint instead raises
`OperatorCheckpointSupersededError`, with `code: 'operator_checkpoint_superseded'`
and an optional `minimumBlock`. Refresh the checkpoint and explicitly approve a
new `setOperator()` signature; the SDK never automatically retries or re-signs.
Operator lifecycle
signatures also bind the agent, chain, contract and grant version. Old queued
requests do not become valid again when the same wallet is reappointed.
Authorization is checked again before execution; an operation already sent to the
provider may still complete.

Only `setOperator` requests `GET /operator?seal_id=...&checkpoint=true` for the current
version and a fresh end-of-block checkpoint. The owner signs that exact block
number and hash. The SDK rejects unsafe JavaScript block numbers, malformed hashes
and missing checkpoints rather than inventing one. A successful write then
re-reads ordinary metadata: one anchor GET, one PUT and one metadata GET, with no
automatic retry or re-signing if the anchor is unavailable.

`revokeOperator` reads ordinary metadata for the owner and base version, signs
`checkpoint: null`, then re-reads ordinary metadata after PUT. Revocation does not
request a new anchor or depend on Transfer-log availability; it still requires
the current owner's fresh, scoped signature and the matching base version.
A hand-written revocation with a non-null checkpoint is rejected with HTTP 400.

For appointment, the attestor verifies the owner at a fresh snapshot `T` and that
no Transfer occurred after the signed anchor `H` through `T`. It reads canonical
headers and Transfer logs, not historical state at `H`, so state pruning does not
shorten the five-minute `issued_at` signing window. Validation spans at most
10,000 blocks; an older checkpoint or an intervening Transfer requires an
explicit refresh and new signature. Neither grant writes nor later execution
require an archive RPC. The attestor records acceptance bound to the signed
proof, signature and grant version. Later execution uses that admission fact,
one canonical-header lookup, live ownership and the current grant; acceptance is
not an additional cryptographic proof.

New anchors use the latest block, not a delayed confirmed block. Missing headers
or an RPC lag return HTTP 503; a hash mismatch rejects the grant. A delayed indexer
event in block `H` or earlier does not erase a grant anchored to the end of `H`.
An indexed ownership transfer after `H` invalidates it. Revoking a transfer away
and back to the same wallet depends on the indexer catching up; live owner checks
alone cannot detect that round trip.

Each lifecycle call or retry resolves its operator authority and deployment at
most once and reuses that request's data for sandbox routing and model-key
planning. The next call reads them again. This is not a grant cache, and
API/worker authorization checks still run independently.

NFT transfer invalidates the previous owner's delegation and boot authorization.

## Container proof and scope

The operator signs runtime requests and pays for the sandbox. Boot authorization
continues to name the real NFT owner. `/provision` retains the provider v3
certificate, pinned container identity and boot-proof checks; an operator wallet
signature cannot replace them. The agent key is encrypted to the verified
container, and owner credentials are delivered through the existing provision
channel.

When an accepted create finishes, the worker rechecks its owner, grant and boot
generation. Expiry of the original request envelope alone does not discard it.
If a dependency is temporarily unavailable, the worker retries within a bound
and retains the created sandbox durably for later revalidation. Cleanup follows
an explicit rejection of authority or boot generation, not a dependency outage.
The grant's own `expiresAt` remains a permission boundary: if it expires during
create, the result cannot be bound to the agent. The worker never extends it to
finish an operation.

This feature adds authorization, not an idle scheduler or an always-on wake
gateway. Stop keeps its existing semantics: it does not add a final state flush
or guarantee that no task is running. An application must make those decisions
before requesting a stop.

If the database cannot save an accepted create result after bounded retries, the
worker preserves the sandbox and reports its ID for attestor admin intervention.
Automatic recovery requires that persisted result.
