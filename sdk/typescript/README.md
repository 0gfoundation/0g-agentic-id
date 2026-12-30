# 0g-agentdna

[![npm](https://img.shields.io/npm/v/@0gfoundation/0g-agentdna.svg)](https://www.npmjs.com/package/@0gfoundation/0g-agentdna) [![license: MIT](https://img.shields.io/npm/l/@0gfoundation/0g-agentdna.svg)](./LICENSE)

**0G AgentDNA** TypeScript SDK for the AgenticID protocol — deploy, call, and build on-chain reputation for autonomous AI agents. Built on [viem](https://viem.sh).

```bash
npm install @0gfoundation/0g-agentdna viem
```

**What do you want to do?**

- **Deploy & run your own agent** → [Quickstart](#quickstart)
- **Call another agent, leave reputation** → [`ag.reputation`](#agreputation--serve-proof--feedback)
- **Independently verify a serve-proof** → [serve-proof primitives](./GUIDE.md#advanced) (in the guide)

> This README is the **interface reference** — signatures and shapes. The **[Guide](./GUIDE.md)** explains the reasoning behind each call; the [repo](https://github.com/0gfoundation/0g-agentic-id) has protocol docs + source.

Upgrading from the old SDK/CLI? See [migration](./MIGRATION.md) ([中文](./MIGRATION.zh.md)).
Provider registration, CLI switching, and image rollout: [providers](./PROVIDERS.md) ([中文](./PROVIDERS.zh.md)).

## The API at a glance

One entry point: agent, reputation, and admin namespaces + top-level ops.

| Surface | What |
|---|---|
| `ag.agent` | agent lifecycle (deploy / clone / transfer), reads (owner, agentSeal, iData…), agent-seal gas top-up |
| `ag.reputation` | capture a TEE-signed serve-proof, verify it, submit/read on-chain feedback |
| `ag.credentials` | the owner's credentials for an agent's sealed credential proxy: set, remove, approve requests, MCP login, audit |
| `ag.ack()` / `ag.ackStatus()` | acknowledge the sandbox provider's version (only a wallet that pays from a deposit does) |
| `ag.deposit()` / `ag.getBalance()` | fund / read the prepaid sandbox balance (pay-as-you-go runtime) |
| `ag.getBalanceDetail()` / `ag.requestRefund()` / `ag.withdrawRefund()` | full 3-value account view; withdraw prepaid funds (time-locked two-step) |

Backends (AgenticID / the canonical ERC-8004 ReputationRegistry + VerifiedFeedbackRegistry / TappRegistry / SandboxServing contracts + the attestor's HTTP endpoints) are hidden behind the facade — you don't decide which call is on-chain and which is HTTP.

## Quickstart

```ts
import { AgentDNA } from '@0gfoundation/0g-agentdna';

// 0G mainnet; for the Galileo testnet use 'https://agentdna-testnet.0g.ai'
const ag = await AgentDNA.fromAttestor('https://agentdna.0g.ai', {
  account: process.env.PRIVATE_KEY as `0x${string}`,   // omit for read-only
});
```

`fromAttestor` reads the attestor's `GET /config` and fills all contract addresses, RPC, and appIds — the URL alone pins the environment (0G AgenticID is ERC-8004 identity + reputation, plus ERC-7857 sealed intelligent data). Manual construction (`new AgentDNA({ addresses, … })`), `overrides`, custom `walletClient`, and the full config shape are covered in the [setup guide](./GUIDE.md#setup).

**What you pass grows with what you do:**

| You want to… | Pass |
|---|---|
| read the chain (owner, balance, agent data) | `addresses` only (RPC has a built-in default) |
| write to the chain (deploy, transfer, feedback) | `+ account` |
| manage containers / see deploy status | `+ attestorUrl` |

Bindings used in the snippets below:

```ts
const agentId = 33n;          // ERC-7857 tokenId (ERC-721-compatible)
const owner = '0xAaAa...';    // the address that owns the agent
const buyer = '0xBbBb...';    // the address leaving feedback (attribution is msg.sender)
```

## Delegation records: a browser login, a platform record

The browser entry (`@0gfoundation/0g-agentdna/browser`) logs the console in
once with the wallet and then acts through a `session` delegation record
([docs/delegations.md](../docs/delegations.md)). The attestor takes the
record right after the wallet signs it:

```ts
import { AgentDNA, createSessionLogin, localStorageLoginStore, signOutThisDevice } from '@0gfoundation/0g-agentdna/browser';

const store = localStorageLoginStore();
let login = await store.load();
if (!login) {
  login = await createSessionLogin({ provider: window.ethereum, domain, attestorUrl });  // one wallet prompt, one registration
  await store.save(login);
}
const ag = await AgentDNA.fromAttestor(attestorUrl, {
  delegation: { record: login.record, signature: login.signature, holderKey: login.holderKey },
});

await ag.agent.getSettings(sealId);      // signed by the holder, record riding the request
await ag.agent.start(sealId, sandboxId); // lifecycle envelope, holder-signed too
await ag.delegations.list();             // the attestor's logins and operator records

await signOutThisDevice(store, (l) => ag.delegations.revoke(l));  // holder-signed, no wallet
```

The holder key is generated and kept in the browser. Money and ownership
(transfer, deploy/clone, operator grants) and every credential set still ask
the wallet: under the login alone `ag.credentials` lists entries, answers
pending requests and runs the web-login routes, while `put`, `remove`,
`setAllowReveal`, `setModelKey`, `sealModelKey`, `removeModelKey` and
`setNotifyAddress` throw `OwnerWalletRequiredError`. Hand the writes the owner's
wallet and it signs the new set, once; the login signs everything around it:

```ts
await ag.credentials.put(sealId, entries, { baseVersion, wallet: { walletClient, account } });
await ag.credentials.setModelKey(sealId, '0g-compute', key, { wallet: { walletClient, account } });
```

A write also hands the new set to the running agent and tells in `applied`,
`pushWarning` and `skipped` whether the agent took it: until it does, it goes on
with the old one. With `push: false` a write only stores;
`ag.credentials.apply(sealId)` hands the stored set over, as often as needed and
without a signature. A runtime older than 0.7.0 knows no logins and takes a set
from the owner only: `ag.credentials.apply(sealId, { wallet })`.

Sign out everywhere is
`ag.delegations.revokeSessions()`, which the wallet signs. The bundle is
proven free of Node built-ins by an esbuild test in `npm test`.

The login key sits in the console origin's storage (localStorage), so any
script running on that origin can use it until it expires or is revoked —
the 7-day cap and sign-out bound that damage, and your console must serve a
strict `Content-Security-Policy`, since nothing else walls the key off from
scripts on the same origin.

### Issuing a platform record

An owner issues an `operator` record for a platform from the wallet; it is
signed once and registered at once:

```ts
import { createOperatorRecord } from '@0gfoundation/0g-agentdna';

const { record, signature } = await createOperatorRecord({
  attestorUrl, provider: window.ethereum, domain,
  holder: platformAddress,
  agents: [sealId],
  permissions: ['start', 'stop', 'logs'],   // from operator_allowed; never credentials
});
```

The owner hands `{ record, signature }` to the platform, which keeps a key
for `holder` and works with `new AgentDNA({ ..., delegation: { record,
signature, holderKey } })`: its "my agents" are the record's `agents`, and a
call the record does not cover is refused before any request
(`MissingPermissionError`, `AgentOutOfScopeError`). The CLI issues the same
record with `0g-agentdna operator issue`.

### Start and stop from a record

A record's start and stop go through the attestor and are billed to the
owner. Start needs the owner's one-time sandbox grant: the owner's wallet
signs once, at the attestor, that the attestor may start and stop their
sandboxes. The console calls `createSessionLogin` and then
`ensureSandboxGrant`:

```ts
import { ensureSandboxGrant } from '@0gfoundation/0g-agentdna/browser';

const { grantee, prompted } = await ensureSandboxGrant({
  attestorUrl, provider: window.ethereum,
});
```

The wallet prompt appears only the first time ever for that owner — on a new
device or a new login `ensureSandboxGrant` sees the stored grant and prompts
nothing (`prompted: false`, the wallet untouched). After that,
`ag.agent.start(sealId, sandboxId)` on the session never asks the wallet: the
attestor starts with its own identity under the grant, and `ag.agent.stop`
needs no grant.

`agent.start` throws `SandboxGrantMissingError` (`code:
'sandbox_grant_missing'`) when the owner has no grant or revoked it — call
`ensureSandboxGrant` again to re-prompt once. `ag.sandboxGrant.revoke()`
(taken from the owner's wallet, not a session) takes the grant back;
`ag.sandboxGrant.status(owner?)` reads it, and `ag.sandboxGrant.allow()`
creates it outside the browser helper.

## `ag.agent` — lifecycle + reads

> `iData` is the encrypted content minted for an agent (persona, skills, memory). `deploy` assembles it from `name`/`description`/`inference` via `defaultIData()` (the persona seed alone); pass your own `iData` for full control ([details in the guide](./GUIDE.md#the-runtime-image-framework-and-idata-shapes)).

```ts
import { parseEther } from 'viem';

// deploy — signs the deploy + sandbox-create envelopes, POSTs them to the attestor
const params = {
  name: 'Sage',
  description: 'a helpful agent',
  inference: { provider: '0g-compute', model: 'claude-sonnet-5' },   // optional (see listModels())
  sandbox: { apiKey: process.env.AGENT_API_KEY },        // sealedImage optional — pass only to pin a specific image
};

// deploy/clone are ASYNC (submit → mint → provision). `wait` picks how far to block:
//   omit → accepted · 'minted' → +agentId · 'running' → +url
const { sealId, agentSealAddr, agentId } = await ag.agent.deploy(params, { wait: 'minted' });
const { url } = await ag.agent.deploy(params, { wait: 'running' });
await ag.agent.deploy({ ...params, sandbox: undefined }, { wait: 'minted' });   // mint-only, no container

// or fire-and-forget:
const dep = await ag.agent.deploy(params);              // → { sealId, agentSealAddr }
const id  = await ag.agent.waitForMint(dep.sealId);     // → 34n; throws on phase=failed or timeout

// clone — source owner mints a copy for another owner (attestor re-keys the sealed data)
const cl = await ag.agent.clone({ sourceAgentId: agentId, targetOwner: newOwner }, { wait: 'minted' });
// → { sealId, agentSealAddr, agentId }

// clone, contract mode (issue #133 marketplace fork) — the BUYER (connected
// wallet == targetOwner) signs an intent binding the policy context, and the
// source owner's on-chain ICloneAuthorizer decides:
const fork = await ag.agent.clone(
  { sourceAgentId, targetOwner: buyer, authorization: { authData: purchaseReceipt } },
  { wait: 'minted' },
);
// authorization.authorizer is optional — read live via cloneAuthorizerOf when
// omitted. See the GUIDE's marketplace-fork walkthrough.

// transfer — ERC-7857 (old container reaped async by the indexer; don't gate on phase right after)
await ag.agent.transferFrom(owner, newOwner, agentId);       // → "0x…"
await ag.agent.safeTransferFrom(owner, newOwner, agentId);   // → "0x…"

// reads
await ag.agent.ownerOf(agentId);            // → "0x…"
await ag.agent.getAgentSeal(agentId);       // → "0x…"   the agent's on-chain signing key (address)
await ag.agent.getSealId(agentId);          // → "0x…"   bytes32 seal id (== deploy's sealId)
await ag.agent.getAgentIdBySealId(sealId);  // → 33n     reverse lookup
await ag.agent.isSealIdBound(sealId);       // → true
await ag.agent.intelligentDatasOf(agentId); // → [{ dataDescription /* JSON string */, dataHash }, …]
await ag.agent.sealedKeysOf(agentId);       // → ["0x04…", …]   one sealed key per iData entry
await ag.agent.balanceOf(owner);            // → 5n      agents owned by `owner`

// agent-seal gas — the agent's own on-chain-write budget
await ag.agent.topUpAgentSeal(await ag.agent.getAgentSeal(agentId), parseEther('0.01'));   // → "0x…"

// runtime lifecycle (owner or appointed operator; on-chain identity preserved)
await ag.agent.stop(sealId, sandboxId);
await ag.agent.stop(sealId, sandboxId, { wait: 'stopped' });
await ag.agent.start(sealId, sandboxId);      // resume a STOPPED container
await ag.agent.start(sealId, { apiKey });     // owner: resume current sandbox, or first provision if no mapping
await ag.agent.reset(sealId, { framework, apiKey });   // recreate an EXISTING container
// start/reset of an agent with no settings document that is a clone or has
// provisioned before first store the default model (0g-compute) as its settings
// (one more owner signature), so it does not boot without a model.
await ag.agent.retry(sealId, { apiKey });     // resume a 'failed' deploy (do NOT redeploy — that orphans the mint)
Stop only asks the attestor: it answers 202 and its worker carries the stop
out, so the call above returns as soon as the request is taken on — the stop
has not happened yet. With `wait: 'stopped'` the call blocks until the public
row says it landed: it resolves on any phase but `running`, throws
`StopRefusedError` when the row records a new `stop refused: …`, and after
`timeoutMs` (90 s) an error saying the agent has not stopped yet and still
runs.
await ag.agent.listDeployments();             // public listing; sandboxId/lastProvisionError/containerStatus null (owner+agentSeal present on minted rows)
await ag.agent.listMyDeployments();           // owner-signed; full detail
// row → { agentId, sealId, phase, sandboxId, url, owner, agentSeal, name, createdAt, lastProvisionError, containerStatus, migrate }
// migrate (owner listing only): { version, framework, until, urgent, state } | null — a published
// release replaces this agent's image: reset it by `until` (state 'recommended' | 'soon' | 'overdue').
await ag.agent.releases();                    // the attestor's release notices, newest first (GET /releases)
// phase: 'deploying' | 'running' | 'stopped' | 'offline' | 'failed'
// containerStatus: { level, reason, at } | null — the container's last report. phase
// shows a 'warning' as 'running' (e.g. reason "owner settings unusable…": no model).

// settings — the owner's configuration document (which model the agent thinks
// with, and how hard). Stored by the attestor as an OPAQUE blob and applied by
// the container, so widening the vocabulary never needs an attestor change.
// Owner-signed BOTH ways — it is on no listing and on no public row.
const { settings, version } = await ag.agent.getSettings(sealId);
//   settings → { provider, model, thinking, others, versions } | null   (null = never configured)
//   version  → the number to write back against (0 when there is no document)
await ag.agent.setSettings(sealId, { ...(settings ?? {}), model: '0gm-1.0-35b-a3b', thinking: 'high' }, {
  baseVersion: version,                       // compare-and-swap: a stale one is refused, not applied
  onWarn: console.warn,                       // advisory provider catalog check, run before signing
});                                           // → { version }
```

`ag.lookAhead('start' | 'reset', { sealId, payFrom })` asks at once for
everything such a call reads before it goes out: the agent's public row (also
returned, as `row`), its operator, for a reset its settings, credential set and
providers, and with `payFrom` what that way of paying needs. The calls that
follow within 5 seconds use those answers instead of asking one thing after
another; a write drops them. What the wallet signs to read is signed then, so
use it with a key that signs without asking. The CLI does so when you press
Enter on `start` and `reset`.

`setSettings` writes the WHOLE document (spread the current one to change a field) and is owner-signed: the attestor verifies the signer against the **live on-chain owner**, so a seller cannot keep configuring an agent they sold — and the same signature gates the READ, because the document is the owner's, not public. It is deliberately **not** on chain — configuration is re-suppliable, where the agent's memory is not. The container picks it up on its next boot (`reset` to apply immediately) and reports success, which promotes it to last-known-good; a container that keeps coming back WITHOUT ever confirming is handed that last-known-good document instead, so a document that prevents boot costs a boot rather than the agent. `others` is an opaque JSON section for that framework's own knobs — the platform neither parses nor validates it. On 0g-harness, `versions: { sealed, harness }` pins the layered runtime to versions the trust registry lists (`ag.agent.listedVersions()`); the [guide](./GUIDE.md#agagent--lifecycle--reads) has the rule. `onWarn` is advisory only: an unlisted model is reported against its provider's configured catalog without blocking; native providers without a catalog accept manual model IDs. Non-compute providers require runtime image support and a provider-bound key; see [providers](./PROVIDERS.md).

Every write is a **compare-and-swap** on `baseVersion` — the version you read before editing (0 = "no document yet"). If the stored version has moved on, the write is refused with `SettingsConflictError`, which carries the document that is actually there. Re-read, re-apply, write again; do not loop on it, or the other writer's change is the one that disappears.

The [lifecycle guide](./GUIDE.md#agagent--lifecycle--reads) covers async phases, transfer teardown, mint-only vs first-provision, `apiKey` handling, and failure reasons.

For operator-funded hosting, the owner mints without a sandbox, configures its
settings and credentials, then calls `agent.setOperator(sealId, operatorAddress)`.
The operator funds its own sandbox balance and calls `agent.start(sealId)` /
`agent.stop(sealId)` without model-key options. Every grant update retires the
current runtime; provision again after a change. See [runtime operators](./OPERATORS.md)
([中文](./OPERATORS.zh.md)).

A model key given to `deploy` / `start` / `reset` / `retry` is stored in the agent's credential set. While older images are in use it also rides the request: `start` / `reset` / `retry` seal it to the agent (`SEAL_SECRET_ENV`) when the attestor advertises `secret_env_scheme`, so the owner's wallet prompt never shows it. A one-shot `deploy` with `sandbox` still signs it in clear; to avoid that, deploy without `sandbox`, then `start(sealId, { apiKey })`. When your server supplies the key and a user signs, seal it on the server with `credentials.sealModelKey(sealId, { owner, provider, apiKey })` and have the browser store the result with `credentials.setModelKey` (or pass it to `start` / `reset` / `retry` as `sealedModelKey`), so the key never reaches the browser. See the [guide](./GUIDE.md#the-runtime-image-framework-and-idata-shapes) for `secretEnv: 'sealed' | 'plaintext'` and `SecretEnvRefusedError`.

**Three IDs, same agent:**

| Identifier | What it is | Used by |
|---|---|---|
| `agentId` (bigint) | ERC-7857 tokenId (ERC-721-compatible) | reads, transfer, clone, runtimeCosts |
| `sealId` (bytes32) | seal-binding hash; the attestor's deployment key | stop/start/reset/retry, waitForMint |
| `agentSeal` (address) | the agent's own wallet | topUpAgentSeal, serve-proof signer checks |

Convert freely: `getSealId` / `getAgentIdBySealId` / `getAgentSeal`.

## `ag.reputation` — serve-proof + feedback

When the runtime has a VerifiedFeedbackRegistry configured (`VERIFIED_FEEDBACK_ADDR`; otherwise no response carries a proof and `proof` is `null`), the sealed proxy stamps `X-Agent-Proof` on the agent's **`/api/*` services** (its outward, attributable surface) — not on the owner↔agent chat/UI routes (signing an owner-authenticated channel would be self-dealt reputation). `capture` reads that header; on-chain attribution stays `msg.sender`, and each proof is bound to a single `submitter` (the only address allowed to redeem it). Feedback is **stored in the official canonical ERC-8004 Reputation Registry** (every 8004 reader sees it natively); the local VerifiedFeedbackRegistry records which entries were proof-backed — `giveFeedback` bundles the two calls. The [reputation guide](./GUIDE.md#agreputation--serve-proof--feedback) explains why.

```ts
import { keccak256, toBytes } from 'viem';

// 1. call one of the agent's signed /api/* services and capture the proof (public handle needs no wallet)
const agent = await ag.agent.connect(agentId);
const { response, proof, task } = await agent.fetchWithProof('/api/summarize', {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ q: 'hi' }),
});
// proof → { agentId, submitter, timestamp, deadline, taskHash, dataHashes, frameworkHash, signature,
//           validator /* registry it was signed for — diagnostics, not on-chain */ } | null
// low-level escape hatch: ag.reputation.capture(() => fetch(…))

// 2. verify before spending gas — the signature is bound to addresses.verifiedFeedback
//    (fromAttestor fills it); registryMatches: false = none configured / a different one
if (proof) await ag.reputation.verifyProof(proof, { task });
// → { ok, signerMatches, notExpired, dataOnChain, registryMatches, taskMatches, reasons }
// pass { task } (the TaskExchange fetchWithProof recorded) to also get
// taskMatches — the proof bound to THIS response's bytes, not just the
// signer; ok requires it. task: null (unrecorded) fails closed with ok:
// false. Hand-rolled fetch: pass the TaskExchange itself — for a URL whose
// form is ambiguous (trailing "?") taskRevealOf's element 0 can name the
// wrong URI; verifyProof tries every candidate, so the exchange always
// matches.

// 3. submit feedback — canonical 8004 write (attribution = msg.sender) + TEE
//    verification mark, bundled. On 7702-enabled environments (a feedbackBatcher
//    is advertised) both land in ONE atomic type-4 tx; otherwise two sequential
//    txs. An owner CANNOT attest feedback on their own agent, nor can the
//    agent's own agentSeal or its payment wallet (the verified registry
//    rejects all three). |value| must be ≤ 1e9 with 0..18 decimals.
// inside the same guard — serveProof is ServeProof here; the old `proof!`
// form would have compiled and passed null at runtime
if (proof) {
  const fb = await ag.reputation.giveFeedback({ agentId, value: 5n, serveProof: proof });
  // → { feedbackTx (mined), attestTx (pending — wait it), feedbackIndex }
  await ag.reputation.waitForTransaction(fb.attestTx);
}
// optional params: valueDecimals / tag1 / tag2 / endpoint / feedbackURI / feedbackHash
// escape hatch: attestFeedback(agentId, idx, proof) marks an entry submitted separately
// a v2 proof (0g-harness on the layered runtime: version 2 + sealedHash, harnessHash,
// inferenceURL, model) goes to attestVersionedFeedback — VerifiedFeedbackRegistry
// 1.3.0+, refused before broadcast on an older one; verifyProof also checks its
// layers against the trust registry's lists (layersListed)

// canonical reads (raw 8004 feedback — permissionless, verified or not)
await ag.reputation.getLastIndex(agentId, buyer);          // → 2n
await ag.reputation.readFeedback(agentId, buyer, idx);     // → { value, valueDecimals, tag1, tag2, isRevoked }
await ag.reputation.getSummary({ agentId });               // → { count, summaryValue, summaryValueDecimals }
await ag.reputation.readAllFeedback({ agentId });          // filters: clientAddresses / tags / includeRevoked
await ag.reputation.getClients(agentId);                   // → ["0x…", …]
await ag.reputation.getResponseCount(agentId, buyer, idx, [owner]);   // → 1n

// verified reads (TEE marks — intersect these with the canonical entries)
await ag.reputation.isVerified(agentId, buyer, idx);       // → true
await ag.reputation.getVerifiedSummary({ agentId });       // proof-backed entries only
await ag.reputation.getVerifiedClients(agentId);           // clients with ≥1 verified entry
await ag.reputation.getVerifiedIndexes(agentId, buyer);    // → [1n, …]
await ag.reputation.getServeData(agentId, buyer, idx);     // → { dataHashes, frameworkHash }
await ag.reputation.getServeLayers(agentId, buyer, idx);   // → { sealedHash, harnessHash } (v2 proofs; zero for v1)
// task-receipt opening: pass `task` (method/uri/body hashes/status of the rated
// interaction) to giveFeedback and the contract verifies it against the proof's
// taskHash, recording the URI as the entry's TEE-verified endpoint
// (statusCode: an integer in 100..999 — anything else is refused before broadcast):
await ag.reputation.getVerifiedEndpoint(agentId, buyer, idx);            // → "/hello" ("" if unrevealed)
await ag.reputation.getVerifiedSummaryForEndpoint(agentId, '/hello');    // per-interface verified aggregate

// owner responds to an entry; the client who left it can revoke
await ag.reputation.appendResponse({ agentId, clientAddress: buyer, feedbackIndex: idx, responseURI: 'ipfs://…', responseHash: keccak256(toBytes('thanks')) });
await ag.reputation.revokeFeedback(agentId, idx);          // → "0x…"
```

## `ag.credentials` — owner credentials

The agent writes `[[credential:<name>]]` where a key goes; sealed fills the value in on the way out, only for the hosts and request positions the owner allowed, and removes it from responses. Each value is sealed to the agent's agentSeal key here, in the client; the whole set is signed once (EIP-712 `CredentialSet`), stored at the attestor (compare-and-swap) and pushed to the running agent. The full model is in [`sealed/CREDENTIALS.md`](../../sealed/CREDENTIALS.md).

```ts
const { version } = await ag.credentials.get(sealId);   // definitions, never values; CredentialsUnverifiedError unless this wallet signed the stored set and it is no older than, nor another set at the version of, one seen before (`credentialMarks` keeps that across processes)
await ag.credentials.put(sealId, [
  { name: 'github', value: process.env.GITHUB_TOKEN, hosts: ['api.github.com'],
    positions: [{ kind: 'header', name: 'Authorization', template: 'Bearer {v}' }] },
], { baseVersion: version });                            // CredentialsConflictError when someone wrote meanwhile

// an MCP server: define a login entry, then open the link the agent returns
await ag.credentials.connect(sealId, 'linear');         // → { authorizeUrl }
await ag.credentials.disconnect(sealId, 'linear');      // revoke at the server (RFC 7009) when it can, then remove

// requests from the agent
const waiting = await ag.credentials.pending(sealId);   // sealed's facts, and the agent's reason apart
await ag.credentials.approveOnce(sealId, waiting[0].auth_req_id);   // one-time EIP-712 approval
await ag.credentials.deny(sealId, waiting[0].auth_req_id);
await ag.credentials.pendingCounts();                    // across every agent you own
await ag.credentials.setNotifyAddress('you@example.org');
await ag.credentials.audit(sealId);                      // what the agent did, never values
```

Entries without `value` keep their stored ciphertext; `remove()` and `setAllowReveal()` re-sign the rest. A signing entry (`use: 'sign'`) takes a `signer` (`sigv4`, `hmac`, `jwt`, `wallet`); a login entry takes `mcp: { url }` and no value.

## Top-level ops

Two distinct balances: **`ag.deposit()`** funds the prepaid sandbox balance (compute runtime, pay-as-you-go), **`ag.agent.topUpAgentSeal()`** funds the agentSeal's own gas (the agent's on-chain activity). The [top-level-ops guide](./GUIDE.md#top-level-ops-not-scoped-to-one-agent) explains both in full.

```ts
import { parseEther } from 'viem';

// the deposit payer's acknowledgment of the sandbox provider's version
await ag.ackStatus(owner);   // → { allAcked, missing }   on the deposit way; nothing on the 0G-account way
await ag.components(owner);  // → per-component detail
const ackTx = await ag.ack();   // → "0x…", or null if nothing was missing
if (ackTx) await ag.waitForTransaction(ackTx);

// prepaid sandbox balance (SandboxServing)
await ag.getBalance();                                  // → wei
const depositTx = await ag.deposit({ amountWei: parseEther('0.5') });
await ag.waitForTransaction(depositTx);
```

`deploy()`/`clone()` **preflight** both prerequisites (what the pay way needs acknowledged + balance ≥ 0.1 OG). Bare writes (`ack`/`deposit`/`topUpAgentSeal`) return before mining — `await ag.waitForTransaction(tx)` before reading state back; `giveFeedback` mines the canonical write internally and returns a pending `attestTx` to wait on (more in the [guide](./GUIDE.md#top-level-ops-not-scoped-to-one-agent)).

## iData & framework

You don't pass a sealed image — the SDK resolves it from your `framework` via `GET /config`'s `frameworks[]` (each `{ name, image? }`). `iData` is an array of `{ role, plaintext, extra }`; `deploy` builds a `framework` + `persona` entry by default. The [iData guide](./GUIDE.md#the-runtime-image-framework-and-idata-shapes) has the shapes and rules (WYSIWYS, persona is a one-shot seed, what the attestor validates).

```ts
await ag.agent.refreshProviders(); // refresh the platform registry
ag.agent.listProviders();          // cached provider descriptors
await ag.agent.listModels();   // → ['claude-opus-4-8', …]   the 0G router's live catalog
```

## Cost

```ts
await ag.agent.estimateCosts();          // pricing + cost/min (+ your balance/runway if account set)
await ag.agent.runtimeCosts(agentId);    // + that agent's evolution-gas balance
// → { prepaidBalanceWei, sealGasWei,
//     pricing: { pricePerCPUPerMin, pricePerMemGBPerMin, createFee },
//     costPerMinWei, estimatedRunwayMinutes }
// Pass { cpu, memGb } if the container spec differs.
```

## Paying from a 0G account

An attestor that names a `sandbox_broker` in `GET /config` can also buy a
sandbox through that broker, paid from the 0G account behind your wallet instead
of the prepaid sandbox deposit. The wallet signs as it does on the deposit way,
and the broker looks up whose account that is. When the account does not pay,
the attestor's own sentence reaches you as `AccountRefusedError`. A grant on this
way always ends — days are the caller's to name, at most 366.

```ts
const account = await ag.sandboxAccount();  // signed by the wallet, changes nothing
if (account === null) { /* no 0G account stands behind this wallet */ }
else account;  // accountId, serve (and reason, when not), balanceMicros, leftMicros,
               // sponsored, runningHourlyMicros, spentTodayMicros, spentMonthMicros,
               // keyId (null: the account's user signs in with this wallet)
```

Opening an account, binding a wallet to it and topping it up belong to the
application: the SDK does none of them, and the 0G account service has the API
for it. The CLI does them for its user: `deploy` asks who pays and leads through
it, `account` opens an account or adds the wallet to one that you have, and
`account topup [dollars]` adds money by card.

```ts
// one grant: for this wallet's 0G account, this attestor may create, start,
// stop and delete sandboxes for 90 days — one signature, replaced on renewal
const until = Math.floor(Date.now() / 1000) + 90 * 86400;
await ag.sandboxGrant.allow({ payFrom: '0g-account', actions: ['create', 'start', 'stop', 'delete'], validUntil: until });
await ag.sandboxGrant.status(undefined, { payFrom: '0g-account' }); // what holds now (grant: actions, valid_until)

// every row says the way: '0g-account' | 'deposit' | null
const rows = await ag.agent.listMyDeployments();                    // rows[0].payFrom, rows[0].placement
const { sandboxId, payFrom } = await ag.agent.deployment(rows[0].sealId);

// deploy names the way it pays from; start/stop of an existing sandbox
// follow the way it was bought on (naming the other one is refused unsigned)
await ag.agent.deploy({ name: 'Sage', description: 'helps', idempotencyKey: 'sage-1',
  sandbox: { payFrom: '0g-account' } }, { wait: 'minted' });
await ag.agent.start(rows[0].sealId, { payFrom: payFrom ?? 'deposit' });
await ag.agent.stop(rows[0].sealId, sandboxId ?? rows[0].sandboxId!);
```

A deploy on this way needs a living grant naming `create`, and no acknowledgment (the broker checks the providers); a start
needs the grant that names `start`; a stop needs none. In the CLI `deploy`
asks once who pays, `reset <id> [pay=0g-account|deposit]` moves an agent
between the ways (only a reset moves it), and `account allow <days>` and
`account revoke` manage the permission. Only a wallet that pays from a deposit acknowledges
an app — the sandbox provider's; nobody acknowledges the attestor or the KMS
([what that means](https://github.com/0gfoundation/0g-agentic-id/blob/main/sealed/TRUST_MODEL.md#tapp-as-the-trust-ground)).

### The price and the highest one signed for

`ag.sandboxOffer({ snapshot? })` (or the standalone `sandboxOffer(attestorUrl, { snapshot? })`)
reads what an agent costs on this way now: both prices in millionths of a
dollar per hour and how many providers carry the image; `null` prices mean
nobody does at the moment. Every create that this way pays names the highest
price it signs for, `maxHourlyMicros` in `deploy({ sandbox: { … } })`, `start`,
`reset` and `retry`: given a whole number from 1 to 2^53-1 it is signed;
otherwise the offer for the very snapshot is read and the lowest price and a
half more, rounded up, is signed. Nobody offers the image: `SandboxOfferError`,
nothing signed. Rows also carry what the placement locked: `rows[0].placement.hourlyMicros`
and `stoppedHourlyMicros`, when the broker named them.

### What the last request refused

A start, stop or reset the attestor refused without changing anything is on
the row as `rows[0].lastRefused` — `{ request, reason, at } | null`, for any
phase, until the row moves on — and the waits (`waitForRunning`, `waitForMint`
with a `before`) end with `RequestRefusedError` (`request`, `reason`) for a
fresh one. `StopRefusedError` is one of these: its request is `stop`. A grant
request that timed out or lost its answer is never guessed: the permission is
read back up to three times, and what does not hold is
`SandboxGrantUnknownError`. `SandboxOfferError`, `RequestRefusedError` and
`SandboxGrantUnknownError` are exported from the package root and the browser
entry.

---

## Interacting with a running agent

`ag.agent.client(agentId)` resolves the URL on chain — one handle for every caller; owner ops (`chat`/`chatStream`/`logs`) are present only when `ag` holds the owner key. Multi-window apps: pass `{ instanceId }` — the container seats ONE driving client at a time (a displaced window gets 409; `claimAgent` takes the seat over; callers without an id bypass the gate). See the [guide](./GUIDE.md#agagent--lifecycle--reads).

```ts
const { hello, verification } = await ag.agent.sayHi(agentUrl);
// hello → { agent, owner, public_url, message, services, routes }
//   services: { path, method, description?, input_example?, transport? }   — proof-signed /api/* endpoints
//   transport: "mcp" marks an MCP server endpoint (JSON-RPC over POST):
//   mount `<base><path>` as a streamable-HTTP MCP server in any MCP client —
//   responses carry X-Agent-Proof (when the runtime has a serve-proof
//   validator configured). Per-exchange verification: pass fetchWithProof's
//   returned `task` to verifyProof(proof, { task }) — the verdict's
//   `taskMatches` binds the proof to THIS response's bytes (see mcpServices'
//   doc in AgentClient.ts). Also: the deploy console's copy-ready curl needs
//   `Accept: application/json, text/event-stream` for MCP routes.
//   routes:   { prefix, kind?, auth?, signed, description? }    — framework prefixes (e.g. chat at /v1/)

const agent = await ag.agent.client(agentId);   // agentId OR agentUrl — the SDK fills in the other half
agent.routes; agent.services;

if (agent.chat) {          // present only with an owner key + a declared chat route
  const { choices } = await agent.chat([{ role: 'user', content: 'hi' }]);
}
if (agent.chatStream) {    // streaming variant — yields content deltas
  for await (const delta of agent.chatStream(msgs)) process.stdout.write(delta);
}
const r = await agent.fetch('/v1/models');                            // attaches the bearer if the route asks
const { response, proof } = await agent.fetchWithProof('/api/summarize', { method: 'POST', body });
if (agent.logs) await agent.logs({ tail: 200 });                      // owner-only: the agent's own process log

// Long tasks: when /hello declares a kind "responses" route, chat/chatStream
// already ride it — the turn is owned by a server-side task id, survives
// dropped connections (auto-resume by sequence number), and can be
// re-attached or stopped by id:
let taskId = '';
for await (const d of agent.chatStream!(msgs, { onTask: (id) => (taskId = id) })) process.stdout.write(d);
await agent.task!(taskId);                        // poll {status, output_text}
for await (const d of agent.followTask!(taskId)) process.stdout.write(d);  // re-attach: replay + live
await agent.cancelTask!(taskId);                  // stop the turn

// The agent's own work (0g-harness): turns it opens by itself (a background job
// finished, a reminder came due) and what runs in the background. Each method
// is present only when /hello declares its kind (inbox / events / activities /
// schedules) and this handle holds the owner key:
const box = await agent.inbox!();                 // unread messages + the cursor
if (box.data.length) await agent.ackInbox!(box.data[box.data.length - 1].seq);  // read, for every client
for await (const e of agent.events!({ after: box.cursor, signal })) { /* inbox.message, turn.*, activity.updated, … */ }
await agent.activities!();                        // turns, commands, subagents: who did each, who asked
await agent.stopActivity!('subagent-1');          // one of them; stopAllActivities() for everything running
await agent.activitySteps!('resp_…');             // a turn step by step: model calls (tokens, time), tool calls with arguments and results
await agent.activityOutput!('bash-…');            // a background command's output, read without taking it from the agent
// (tasks()/stopTask() are their deprecated names; zgh-style tasks are createTask() and friends, below)
await agent.schedules!();                         // reminders the agent set for itself

// Images and files (0g-harness). Images ride the message (PNG/JPEG/WebP/GIF,
// base64; 8 per message, 10 MiB each). A model that cannot view images gets
// them as files instead, and onNotice says so. uploadFile (present when /hello
// declares kind "files") puts a file in the agent's file inbox ~/inbox; tell it the path:
const { path } = await agent.uploadFile!('report.pdf', bytes);   // ≤ 25 MiB
for await (const d of agent.chatStream!([{ role: 'user', content: `read ${path}; what is in this screenshot?` }], {
  images: [{ mediaType: 'image/png', data: pngBase64 }],
  onNotice: (n) => { if (n.imagesSavedAsFiles) console.log('model cannot see images:', n.imagesSavedAsFiles); },
})) process.stdout.write(d);

// Steer the running turn (0g-harness, kind "steer"): read before its next model call.
const r = await agent.steer!('use the v2 API instead');  // { merged: true, id, turn } | { merged: false, queued, reason }
if (r.merged) console.log((await agent.steerState!(r.id!)).state);   // pending | merged | turn | dropped

// The owner's sessions (0g-harness, kind "sessions"): each its own conversation,
// sharing persona, skills and memory. owner-chat is the default one behind chatStream.
const s = await agent.createSession!({ title: 'research' });   // or { fork: 'owner-chat', at?: n }
const p = await agent.promptSession!(s.id, 'look into X');     // { merged, id: response id, session }; mode 'steer' reaches a running turn
for await (const d of agent.followTask!(p.id)) process.stdout.write(d);
await agent.sessions!();                          // owner-chat and the rest, newest first
await agent.cancelSession!(s.id);                 // stop its running turn

// Skill proposals (0g-harness, kind "proposals"): changes to the agent's skills it
// drafted from hired work, for the owner to review (0g-harness docs/SKILL_PROPOSALS.md).
const { proposals, autoApply } = await agent.listProposals!();  // pending, applied, …; autoApply = skillProposalsAutoApply
await agent.getProposal!(proposals[0].id);        // effect, diff, basis (the hired jobs' outcomes and lessons)
await agent.approveProposals!([proposals[0].id]); // several apply together: all or none
await agent.revertProposal!(proposals[0].id);     // the skills it changed, back

// Tasks (0g-harness, kinds "tasks" + "task-feed", zgh's task model): a piece of work
// in a session and workspace of its own, ending each run with an outcome record.
const { task, created } = await agent.createTask!({ prompt: 'migrate the db', id: 'task-migrate-1' });  // id taken → created: false
const t = await agent.getTask!(task.id);          // state: queued | working | idle | needs-input | done | failed | archived; records, outcome
await agent.taskInput!(task.id, 'use option a');  // answers open questions; steers a working run ({ mode: 'next' }: its next turn)
await agent.createTask!({ prompt: 'what is wrong here?', images: [{ mediaType: 'image/png', data: b64, name: 'shot.png' }] });  // features.task_images; imagesSavedAsFiles when the model cannot view them
for await (const e of agent.taskFeed!({ signal })) { /* { type: 'task', task } … { type: 'ready' } … */ }
await agent.cancelTaskRun!(task.id);              // stop the run; archiveTask() puts it away

// opinionated shortcuts over client():
const auth = await ag.agent.authenticate(agentId);   // mints the owner token up front (needs a wallet)
const pub  = await ag.agent.connect(agentId);        // explicit PUBLIC handle (never attaches a token)
```

`model` is the framework's own selector, not an LLM name; 0g-harness ignores it. The [interaction guide](./GUIDE.md#interacting-with-a-running-agent-no-console-needed) covers capability signalling and the failure/`retry` flow.

## More

- **[Agents as owners (nested agents)](./GUIDE.md#agents-as-owners-nested-agents)** — an in-container agent runs this SDK as itself over the sign socket (`sealAccount()`), never holding a raw key.
- **[Addresses](./GUIDE.md#addresses)** — a deployment artifact, not baked into the SDK; `fromAttestor` fills them. Exported constants: `ZERO_G_TESTNET` / `ZERO_G_MAINNET` / `RPC_URL` / `CHAIN_ID` / `RECEIPT_WAIT`.
- **[Advanced](./GUIDE.md#advanced)** — raw ABIs + serve-proof primitives (`buildServeProofMessageHash`, `buildServeProofSigningHash`, `signServeProof`, `verifyServeProofSignature`, the last three taking the VerifiedFeedbackRegistry as `validator`, all four picking v1 or v2 by the proof's `version`; `taskHashOf` / `requestUriOf` / `requestUriCandidates` for the taskHash commitment; trust-registry reads) and the canonical digest spec (EIP-191 version 0x00, intended validator = the registry; 0.2.0 is a hard cut from personal_sign).
- **[CLI](./GUIDE.md#cli-0g-agentdna)** `npx @0gfoundation/0g-agentdna` — interactive shell (deploy/use agents, chat with Esc-interruptible turns); `doctor` / `status <agent>` / `list` subcommands with `--json` for scripts.

## Notes

- **Serve-proof binding** — attribution is `msg.sender` at submission; each proof also names a `submitter` (the redeemer) and is signed for exactly one VerifiedFeedbackRegistry. Treat proofs as sensitive regardless of transport.
- **0G receipt timing** — `waitForTransaction` is tuned for 0G (120s + retries); if it times out the tx likely still landed — confirm by reading state.
- **On-chain types** — `value`/`summaryValue` are `int128`, `feedbackIndex` is `uint64` (all bigint).

## Storage paid from a 0G account

When the attestor's `GET /config` names a `storage` block, an agent can keep
its data on 0G Storage, paid by a **card**: a sponsorship of product
`storage` to the agent's own storage account, given by any 0G account — the
owner's or a company's. The attestor makes the storage account (`open`),
whoever pays offers it a card at the 0G account service, and the attestor
takes the offer in the agent's name (`accept`). Money is whole millionths of
a US dollar.

The SDK does the two steps that are the agent's. Offering is the payer's own
business with the account service, so it belongs to the application: the CLI
does it with `storage <id> card <dollars>` for your own agent and with
`storage offer <storage account id> <dollars>` for somebody else's; an
application of yours calls `POST /v1/sponsorships` there
(`sponsor_id`, `beneficiary_id`, `products: ['storage']`, `cap_micros`).

What the card's amount does: it is the ceiling for a month at the storage
service — `max_bytes` is what it pays for a whole month (20 GiB per 1 USD).
What it does not do: once the amount is used up, nothing new is written or
read, but what is stored already **goes on costing** beyond the amount, until
30 days after the card has ended. The giver ends a card at 0G Account. When the giver ends the card, what is stored stays on the giver's bill for 30 days more and is then kept for another 30 days that nobody pays for; when the giver's money runs out, only those last 30 days remain. After that it may be erased.

```ts
let s = await ag.storage.status('0x<seal id>');            // account, state, cap, offers…
if (!s.account) s = await ag.storage.open('0x<seal id>');  // s.account: what a card is offered to
// … whoever pays offers that account a card, and `offerId` comes back …
s = await ag.storage.accept('0x<seal id>', offerId);
```

A container learns at its boot where the agent's data goes. A running agent
that gets a card moves its data at its next start; until then its own wallet
pays for what it saves. A new agent has its data there from the first run when
the attestor holds its container for the card, 20 seconds at most:

```ts
const holds = !!(await ag.attestorConfig()).storage?.deploy_awaits_card;
const dep = await ag.agent.deploy({ name, description, inference,
  ...(holds ? { sandbox: { payFrom: '0g-account' }, awaitStorageCard: true } : {}) });
const { account } = await ag.storage.open(dep.sealId);
await ag.storage.accept(dep.sealId, await offerCard(account!)); // offerCard: yours
```

At an attestor that does not, the agent is minted without `sandbox`, given the
card, and only then started:

```ts
await ag.agent.waitForMint(dep.sealId, { before: dep.stagesBefore });
await ag.agent.start(dep.sealId, { payFrom: '0g-account' });
```

Each row of `listMyDeployments()` also carries `storage: { state, capMicros,
endsAt } | null` — null while the attestor takes no cards. The three calls take
`{ deadline: { at } }` (Unix ms), one limit for several of them; what a wallet
takes to sign is added to it. Refusals are typed: `StorageCardMissingError`
(the agent's data needs a card), `StorageRefusedError` (`reason`, `resetsAt`,
`whose`) and `StorageCardRefusedError` (the giver's side), each with the
attestor's sentence.

A sign-in at the account service opens the whole 0G account of the wallet that
signs it, so the CLI signs one only for the service it knows (chain 16602's) or
the one you set in `AGENTDNA_ACCOUNT_URL` and `AGENTDNA_ACCOUNT_DOMAIN`, both
or neither.
