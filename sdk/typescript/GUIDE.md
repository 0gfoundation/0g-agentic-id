# 0G AgentDNA SDK — Guide

The full guide for **[@0gfoundation/0g-agentdna](https://www.npmjs.com/package/@0gfoundation/0g-agentdna)**:
every method with the reasoning behind it. The package [README](./README.md) is
the terse interface reference (signatures + shapes); this file is the "why".

Protocol docs & full source: **[github.com/0gfoundation/0g-agentic-id](https://github.com/0gfoundation/0g-agentic-id)**.

## Setup

**Fastest path — bootstrap from one URL.** The attestor's `GET /config` self-describes its environment (contract set, chain RPC, component appIds), so the URL alone pins the environment; switching environments is switching URLs. The public 0G attestors are `https://agentdna.0g.ai` (0G mainnet, chain 16661 — real funds) and `https://agentdna-testnet.0g.ai` (0G Galileo testnet, chain 16602):

```ts
import { AgentDNA } from '@0gfoundation/0g-agentdna';

const ag = await AgentDNA.fromAttestor('https://agentdna.0g.ai', {
  account: process.env.PRIVATE_KEY as `0x${string}`,   // omit for read-only; env values are string|undefined, so strict TS needs the assertion
});
// Verifying addresses out-of-band instead of trusting the attestor?
// pass `overrides: { agenticID: '0x…', … }` — explicit always wins.
```

The trust model rests on the TEE attestor — its
/config is as trustworthy as everything else it does, so this is the one
construction path you need.

Not every environment deploys every contract. An address absent from
/config maps to the zero address: `fromAttestor` still constructs (chain
reads, deploy, etc. all work), and the affected namespace fails fast with
a named error only when actually invoked — e.g. an environment without a
VerifiedFeedbackRegistry throws `reputation: this environment has no
VerifiedFeedbackRegistry deployed …` instead of an undecodable ABI error. (Advanced: `new AgentDNA({ addresses, … })`
still exists for hand-picked addresses — audit tooling, or reading a
chain with no attestor running — and `overrides` lets you pin any single
address without giving up the bootstrap.)

Construct **once**. All you need for reads is contract addresses; for writes, add a signing key. The SDK builds its viem clients internally from the RPC + its known chain — you don't hand-build a wallet client. `rpcUrl` and `chain` both default to the 0G Galileo testnet, so they're optional there; for mainnet pass both (below).

```ts
import { AgentDNA, type ContractAddresses } from '@0gfoundation/0g-agentdna';

// Addresses are a deployment artifact — copy the set you target from
// contracts/DEPLOYMENT.md §6, or load from your own config/env. An RPC + these
// addresses fully determine the target contracts.
const addresses: ContractAddresses = {
  agenticID:        '0x…',
  verifiedFeedback: '0x…',   // canonical 8004 reputation registry is discovered FROM it
  teeDataVerifier:  '0x…',
  tappRegistry:     '0x…',
  sandboxServing:   '0x…',
  feedbackBatcher:  '0x…',   // optional — only on EIP-7702-enabled chains (atomic feedback)
};

// read-only:
const ro = new AgentDNA({ addresses });

// with a signer (for writes):
const ag = new AgentDNA({
  addresses,
  account: process.env.PRIVATE_KEY as `0x${string}`,   // a private key (0x…) or a viem Account; enables writes
  attestorUrl: process.env.ATTESTOR_URL,  // for container ops + deploy status (deploy/clone/stop/start/reset/retry/waitForRunning/listDeployments/listMyDeployments)
  // rpcUrl / chain optional — both default to the 0G Galileo testnet (16602)
});
```

**Mainnet by hand.** `rpcUrl` and `chain` default independently to Galileo (`https://evmrpc-testnet.0g.ai` / `ZERO_G_TESTNET`, chain 16602). For the 0G mainnet set (`contracts/DEPLOYMENT.md` §6.2m, chain 16661) pass **both**: `rpcUrl` picks the node, `chain` the chain id every write is signed for — mainnet addresses with the default chain sign every tx for 16602, so writes fail.

```ts
import { AgentDNA, ZERO_G_MAINNET } from '@0gfoundation/0g-agentdna';

const main = new AgentDNA({
  addresses,                       // the §6.2m set
  account: process.env.PRIVATE_KEY as `0x${string}`,
  rpcUrl: 'https://evmrpc.0g.ai',
  chain: ZERO_G_MAINNET,
});
```

Or skip the hand wiring: `AgentDNA.fromAttestor('https://agentdna.0g.ai', …)` takes the addresses, RPC and chain from the attestor's `/config`.

**What you pass grows with what you do** — three tiers:

| You want to… | Pass | Why |
|---|---|---|
| **read the chain** (owner, balance, agent data) | `addresses` only | reads hit contracts directly; the RPC has a built-in default |
| **write to the chain** (deploy, transfer, feedback) | `+ account` | writes need a signature |
| **manage containers / see deploy status** (stop/start, `deploying`→`running`) | `+ attestorUrl` | that status lives in the attestor's DB, not on chain |

`attestorUrl` also lets the SDK auto-resolve a few values from the attestor's `/config` (sandbox-provider address, the apps a deposit payer acknowledges, current sealed image). Without it those methods still work — you just pass those arguments explicitly.

`AgentDNAConfig` full shape: `{ addresses, account?, rpcUrl?, attestorUrl?, walletClient?, chain?, componentAppIds? }`.

- **`account`** — a private key or a viem `Account`. That alone enables writes; the SDK builds the signing (wallet) client for you.
- **`walletClient`** (advanced) — supply your own signer instead of handing over a key, e.g. a browser wallet where MetaMask does the signing and the key never enters your code. `ZERO_G_TESTNET` / `ZERO_G_MAINNET` and `RPC_URL` (the testnet RPC) are exported to help build one.

The snippets below assume these bindings:

```ts
const agentId = 33n;   // an existing agent (ERC-7857 tokenId, ERC-721-compatible)
const owner = '0xAaAa...';   // the address that owns the agent (often your own signer's address)
const buyer = '0xBbBb...';   // the address leaving feedback — whatever wallet `ag` signs with (attribution is msg.sender)
```

---

## `ag.agent` — lifecycle + reads

> **What iData is**: the encrypted content minted on chain for an agent — its persona, skills, memory, etc. You don't hand-write it to deploy: give `name` / `description` / `inference` and the SDK calls `defaultIData()` to assemble the default entry (the persona seed). Pass your own `iData` for full control (shape in [The runtime image, framework, and iData shapes](#the-runtime-image-framework-and-idata-shapes)). The walkthrough below uses the convenient default path.

```ts
import { parseEther } from 'viem';

// deploy — signs the deploy + sandbox-create envelopes and POSTs them to the attestor
const params = {
  name: 'Sage',
  description: 'a helpful agent',
  inference: { provider: '0g-compute', model: 'claude-sonnet-5' },   // which model; optional, defaults to 0g-compute/0gm-1.0-35b-a3b.
                                                   // registered providers: ag.agent.listProviders(); models: ag.agent.listModels({ provider })
                                                   // first to see the router's live catalog before picking `model`.
  // ↑ these two are just inputs to defaultIData(). For full control over
  //   the minted content, pass iData: [...] instead (see the iData section).
  sandbox: {
    // sealedImage is optional — omit it to use the attestor /config's current
    // image (the operator-maintained default; same fallback reset() uses).
    // Pass a name only to pin/rollback (0g-sandbox calls this field `snapshot` on the wire):
    sealedImage: process.env.SEALED_IMAGE,
    apiKey:      process.env.AGENT_API_KEY,        // the model key: stored in the agent's credential set
  },
};

// deploy/clone are ASYNC (submit → mint), like a tx's writeContract → waitForReceipt.
// The first await returns once the attestor ACCEPTS the job; the tokenId doesn't
// exist until the background mint (storage → on-chain mint → setAgentURI).

// `wait` picks how far to block (phase order): omit → accepted; 'minted' →
// through the mint (adds agentId); 'running' → through provision (adds url).
// `{ wait: 'minted' }` blocks on the on-chain MINT only — you get the agentId,
// but the container (and its url) is still ~1-2 min out, so don't reach for it yet:
const { sealId, agentSealAddr, agentId } = await ag.agent.deploy(params, { wait: 'minted' });  // agentId → 34n
// `{ wait: 'running' }` also blocks on PROVISION and returns the reachable base url:
const { agentId: id2, url } = await ag.agent.deploy(params, { wait: 'running' });            // url now hittable
// Mint-only — omit `sandbox` to mint WITHOUT a container: the agent lands
// Offline (minted, no runtime), bring it online later with start(). No
// container means no url, so wait:'running' is rejected here — use wait:'minted':
const { agentId: id3 } = await ag.agent.deploy({ ...params, sandbox: undefined }, { wait: 'minted' });

// Or fire-and-forget — get the sealId now, wait (or poll) for the mint later:
const dep = await ag.agent.deploy(params);            // → { sealId, agentSealAddr }
const id = await ag.agent.waitForMint(dep.sealId);    // → 34n once minted; throws on phase=failed (surfaces the owner-scoped reason) or timeout (tune { timeoutMs, pollIntervalMs })

// clone — the source owner mints a copy for another owner (attestor re-keys the sealed data)
const newOwner = '0x1111111111111111111111111111111111111111';
const cl = await ag.agent.clone({ sourceAgentId: agentId, targetOwner: newOwner }, { wait: 'minted' });
// cl → { sealId, agentSealAddr, agentId }  — the new agent's tokenId; lands Offline for the new owner

// marketplace fork (issue #133) — contract-mode clone. The publisher opts in
// ONCE on chain; after that, buyers clone themselves (the connected wallet IS
// the buyer; the source owner is not involved per request):
//   1. publisher: await ag.agent.setCloneAuthorizer(agentId, marketPolicyAddr)
//      (a marketplace's ICloneAuthorizer contract, configured on the CloneGate
//       satellite; revoke with the zero address. A transfer only SUSPENDS the
//       config — it is effective while you hold the token and silently revives
//       if you re-acquire it, so revoke explicitly if you mean forever)
//   2. buyer:     await ag.agent.clone({
//                    sourceAgentId: agentId,
//                    targetOwner: buyerAddress,          // must equal the connected wallet
//                    authorization: { authData: '0x...' } // opaque bytes → the authorizer
//                 }, { wait: 'minted' })
// The buyer signs an intent under a DISTINCT domain (AgenticID.CloneContract.v1)
// whose canonical binds the FULL policy context — keccak256(authData) and the
// authorizer address alongside the operation fields — so a marketplace backend
// can relay the request verbatim but cannot retarget or re-source it, resubmit
// it under different auth data (each variant would be a fresh, buyer-billed
// clone), or carry it across a policy rotation. The on-chain authorizer
// decides (pre-checked for a friendly 403, enforced atomically inside the
// cloneFrom mint — no verify-mint race).
// Lineage: await ag.agent.cloneSourceOf(cloneAgentId) → sourceAgentId

// Upstream merge (docs/clone-merge.md, 0g-harness): a clone takes in its
// source's later persona, skills and memory without losing its own changes.
// What the chain alone says, no container needed:
await ag.agent.upstreamOf(cl.agentId);   // the clone minted above
// → { sourceAgentId: 7n, mergeAllowed: true, sourceDigest: '0x…', mergedDigest: '0x…', hasUpdate: true, deferred: 0 }
//   deferred: units the last merge from this source left for the owner (the
//   clone kept its own version; the next merge brings them back).
//   sourceAgentId null: not a clone, or no CloneGate here; mergeAllowed null: a
//   CloneGate before 1.2.0, which cannot tell; mergedDigest null: never merged
//   from this source — hasUpdate then compares with the clone's own iData at
//   its mint (the source's at clone time, read from chain history once per
//   process), null when the RPC serves no history. Digests are
//   upstreamDigest(hashes): keccak256 of the intelligentDatasOf dataHashes
//   concatenated in order. The merge itself runs in the clone's container
//   (mergeUpstream, below).

// idempotencyKey is optional on deploy/clone — the SDK generates one per call. Pass
// your own STABLE key to make a retry dedupe server-side (same key → the attestor
// returns the existing deploy/clone instead of minting a duplicate):
// await ag.agent.deploy({ ...params, idempotencyKey: 'order-4711' });

// transfer — ERC-7857. Teardown of the old owner's container is ASYNC: the
// attestor reaps it by watching the chain (indexer), so it lags the tx by the
// indexer's catch-up delay. Right after transfer, phase may still read
// 'running', then '400', then 'offline' — not a bug and not a security gap:
// the on-chain owner-gate flips to the new owner at once (the old owner can no
// longer control it — see TRUST_MODEL), the lingering container is just an
// unreachable husk being cleaned up. Don't gate on phase right after transfer;
// wait for 'offline', or let the new owner reset()/start() a fresh container
// (identity persists). The indexer-watched reap is the backstop that stays:
// anyone can transferFrom directly on chain, bypassing any "stop-first" path,
// so teardown must be reactive.
await ag.agent.transferFrom(owner, newOwner, agentId);      // → tx hash "0x…"
await ag.agent.safeTransferFrom(owner, newOwner, agentId);  // → tx hash "0x…"

// reads
await ag.agent.ownerOf(agentId);            // → "0x…"    current owner
await ag.agent.getAgentSeal(agentId);       // → "0x…"    the agent's on-chain signing key (address)
await ag.agent.getSealId(agentId);          // → "0x…"    bytes32 seal id (the same value deploy returned as `sealId`)
await ag.agent.getAgentIdBySealId(sealId);  // → 33n      reverse lookup (sealId from deploy above)
await ag.agent.isSealIdBound(sealId);       // → true
await ag.agent.intelligentDatasOf(agentId);
// → [ { dataDescription: '{"role":"framework","storage_ptr":{…},"encryption":"AES-GCM-256"}', dataHash: '0x…' }, … ]
//   dataDescription is a JSON STRING (role + storage pointer + cipher) —
//   extract the role via JSON.parse(d.dataDescription).role, don't compare it to 'framework' directly
await ag.agent.sealedKeysOf(agentId);       // → [ "0x04…", … ]   one sealed key per iData entry
await ag.agent.balanceOf(owner);            // → 5n       agents owned by `owner`

// send native gas to the agent's own key so it can self-fund its on-chain writes
const agentSeal = await ag.agent.getAgentSeal(agentId);
await ag.agent.topUpAgentSeal(agentSeal, parseEther('0.01'));   // → tx hash "0x…"

// runtime start / stop / reset (owner or appointed operator; identity preserved):
await ag.agent.stop(sealId, sandboxId);     // stop a running container
await ag.agent.start(sealId, sandboxId);    // resume a STOPPED container
await ag.agent.start(sealId, { apiKey });   // owner: resume the mapped sandbox, or first
                                            // provision when there is no mapping.
                                            // A failed resume never implicitly creates
                                            // another paid sandbox; use reset explicitly.
                                            // apiKey: see "The model key" below.
await ag.agent.reset(sealId, { apiKey });   // recreate an EXISTING container on 0g-harness:
                                            // re-read iData from chain (an agent on a
                                            // retired framework is converted).
                                            // sealedImage optional.
// A booting agent with no settings document uses the model pinned in its minted
// persona, which leaves the chain at its first commit. So OWNER start and reset of an
// agent that has no document and is a clone or has provisioned before first
// store DEFAULT_PERSONA_INFERENCE (0g-compute) as its settings: one more owner
// signature, after every check that can refuse the call; an existing document is
// never replaced. To start such an agent on another provider, write its settings
// (setSettings) first. The CLI's reset applies the same rule (needsDefaultSettings).
// Operators call start(sealId)/stop(sealId) after owner configuration; they cannot
// supply model-key options or write settings/credentials. See OPERATORS.md.
await ag.agent.listDeployments();
// → [{ agentId, sealId, phase, sandboxId, url, owner, name, createdAt, lastProvisionError,
//      containerStatus }, …]
//   phase: 'deploying' | 'running' | 'stopped' (owner-stopped, start() to resume)
//        | 'offline' (no running container — never provisioned (mint-only) / failure / timeout /
//          transfer-teardown; on-chain identity persists, use start({apiKey}) or reset) | 'failed'
```

### Settings — the owner's configuration document

One document per agent says which model it thinks with and how hard. It is **not** on chain: configuration is re-suppliable (an owner re-picks a model in ten seconds), where the agent's memory is not, and only the latter earns chain storage.

```ts
const { settings, version } = await ag.agent.getSettings(sealId);
// settings → { provider?, model?, thinking?: 'low'|'high'|'max', others?: <any JSON>,
//              versions?: { sealed?, harness? } } | null
//            null = never configured (not an error)
// version  → what to write back against; 0 when there is no document yet

await ag.agent.setSettings(sealId, { ...(settings ?? {}), model: '0gm-1.0-35b-a3b', thinking: 'high' }, {
  baseVersion: version,               // compare-and-swap (see below)
  onWarn: (w) => console.warn(w),     // advisory model check, run BEFORE signing
});                                   // → { version: 12 }
```

**Whole-document write.** `setSettings` replaces the document — read it first and spread it to change one field. A `thinking` outside `low|high|max` (case-insensitive, as the container compares it) is refused before signing.

**Version picks (0g-harness).** `versions: { sealed, harness }` pins the layered runtime to a sealed program and an official harness version, each by its sha256 (`"0x"` + 64 hex; anything else is refused before signing). A pick for a layer this SDK does not know is written back as it is, as an unknown top-level field is. `ag.agent.listedVersions()` reads what the trust registry lists — `{ registry, sealed: [...], harness: [...] }` in listing order, the last the newest; a failed read throws. The agent runs a pick while it is listed; a layer with no pick keeps its running version while that stays listed and otherwise moves to the newest. The container applies a pushed document at once (`pushSettingsToContainer`), every boot, and every five minutes; the other frameworks ignore `versions`.

**Who may read or write it.** Owner-signed, both directions, against the **live on-chain owner** read at request time — so a seller cannot keep configuring (or reading) an agent they already sold. The SDK signs `AgenticID.Settings.v1:<sealId>:<ts>:<base_version>:<sha256 of the document>` (EIP-191) for a write, and the same message minus the digest for a read (`GET /settings`, no body, base version 0). A rejected call is a clearly-worded HTTP 401. The document is on **no** listing tier and on no public deployment row: `getSettings` is the only way to read it.

**Compare-and-swap.** `baseVersion` is the version you read before editing. If the stored version has moved on — another client, another device, a replayed request — the write is refused with `SettingsConflictError`, which carries the live document and its version:

```ts
import { SettingsConflictError } from '@0gfoundation/0g-agentdna';

try {
  await ag.agent.setSettings(sealId, next, { baseVersion: version });
} catch (e) {
  if (!(e instanceof SettingsConflictError)) throw e;
  console.warn(`someone else wrote version ${e.currentVersion}:`, e.current);
  // re-apply your edit onto e.current and write again against e.currentVersion
}
```

Do not wrap that in a retry loop. The refusal exists so a human sees the other writer's change before deciding what survives; a loop makes the change disappear silently, which is the failure the version guard was added to prevent.

**Why the signature covers a digest and not the document.** The signed statement rides an HTTP header, so it must stay short and ASCII, while the document is large and may be non-ASCII. The SDK produces the digest and the request body from **one** serialization, so the two can never disagree.

**Who understands the contents.** The attestor does not: it stores the blob opaquely, serves it to the container, and gates the write. All meaning lives in the sealed container, which is why widening the vocabulary — a new field, a new framework knob — never requires an attestor change. `framework` is the explicitly opaque section for a framework's own knobs; the platform's guarantees cover the named fields only. The SDK follows the same rule: a field it has never heard of survives a read-modify-write untouched, so an older client can never erase a newer setting.

**When it takes effect.** The container receives it on **every** boot — including a resume, which a container-create-time environment variable would miss — and the first `running` report after a push promotes it to last-known-good. A container that keeps coming back without ever confirming one is handed the last document a boot did confirm instead, so pushing a document that prevents boot costs a boot rather than the agent. Nothing rolls a document back on an error report: an unhealthy agent is exactly when an owner needs to be able to land a fix.

**The model check is advisory.** `onWarn` checks the selected provider's configured catalog before signing. An unlisted model is reported without blocking; an unreachable catalog produces no warning. Native providers without a catalog accept manual model IDs. Omit `onWarn` and no catalog request is made. Provider support and credential binding are separate required checks; see [providers](./PROVIDERS.md).

**Which identifier does what** — three IDs refer to the same agent from different angles:

| Identifier | What it is | Used by |
|---|---|---|
| `agentId` (bigint) | the ERC-7857 tokenId (ERC-721-compatible) — the on-chain identity | most reads, transfer, clone, authenticate, runtimeCosts |
| `sealId` (bytes32) | the seal binding's hash id — what the attestor keys its deployment records by | stop / start / reset, waitForMint, deployment rows |
| `agentSeal` (address) | the agent's own signing key as an address — its wallet | topUpAgentSeal, serve-proof signer checks |

Convert freely: `getSealId(agentId)` / `getAgentIdBySealId(sealId)` / `getAgentSeal(agentId)`.

---

## `ag.reputation` — serve-proof + feedback

Each agent runs its **own** serve endpoint — whatever HTTP API it needs; the protocol doesn't prescribe one, so it can differ completely from agent to agent. The invariant is the **sealed proxy** in front of it, which — when the runtime has a VerifiedFeedbackRegistry configured (`VERIFIED_FEEDBACK_ADDR`; otherwise no response carries a proof) — stamps an `X-Agent-Proof` header on the agent's **outward, attributable surface** — the agent-registered `/api/*` services (the agent's own code serving an external task). It does **not** sign the owner↔agent steering routes (the framework's chat/UI, reached with the owner token from `/_seal/auth`): signing an owner-authenticated channel would let the owner mint proofs for talking to their own agent (self-dealt reputation). So `capture` reads the header on a call to one of the agent's own `/api/*` services. The SDK doesn't model the call — you invoke the agent however it expects, and `capture` just reads that header. On-chain **attribution** stays `msg.sender` at submission, but each proof is now bound to a **redeemer**: the proof's `submitter` (echoed from the caller's `X-Client-Address` request header) is the only address the contract lets redeem it, so a captured proof can't be front-run by another submitter.

```ts
import { keccak256, toBytes } from 'viem';

// 1. call one of the agent's signed /api/* services and capture its serve-proof.
//    A public handle needs no wallet; `fetchWithProof` reads the X-Agent-Proof
//    the sealed proxy stamps on /api/* responses. (The chat route is NOT signed
//    — reputation comes from the agent's own /api/* services, not from chatting.)
const agent = await ag.agent.connect(agentId);        // public handle; or ag.agent.client(agentId)
const { response, proof } = await agent.fetchWithProof('/api/summarize', {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ q: 'hi' }),
});
const data = await response.json();                   // your normal response body
// proof → { agentId: 33n, submitter: "0x…", timestamp: 1719_000_000n, deadline: 1719_003_600n,
//           taskHash: "0x…", dataHashes: ["0x…"], frameworkHash: "0x…", signature: "0x…",
//           validator: "0x…" } | null
//   (validator = the VerifiedFeedbackRegistry the proof was signed for; diagnostics
//    only — it is not part of the on-chain proof)
// A 0g-harness agent on the layered runtime signs a v2 proof, which adds what
// each layer ran: { …, version: 2, sealedHash: "0x…", harnessHash: "0x…",
//   inferenceURL: "https://…" (or "" when the framework dials its provider itself),
//   model: "…" }. Without `version` it is v1 (every other image). The version picks
// the digest and the registry entry point; the SDK handles both.
// low-level escape hatch (you build the whole request): ag.reputation.capture(() => fetch(…))

// 2. verify before spending gas (signer == on-chain agentSeal, deadline, dataHashes ⊆ iData).
//    The signature is bound to addresses.verifiedFeedback (fromAttestor fills it), and is
//    checked as strictly as the registry does (65 bytes, v ∈ {27,28}, low s).
//    `ok` also needs dataOnChain, which the registry does NOT check (it records the
//    proof's dataHashes as the serving version): a proof from before the agent's latest
//    state commit still redeems, so gate a rating on signerMatches && notExpired, as
//    the CLI's `rate` does.
await ag.reputation.verifyProof(proof);
// → { ok: true, signerMatches: true, notExpired: true, dataOnChain: true, registryMatches: true,
//     layersListed: null, taskMatches: null, reasons: [] }
// layersListed: null for a v1 proof. For v2, whether the image (frameworkHash),
// the sealed program and the official harness version it names are all on the
// trust registry's lists now (AgenticID.trustRegistry(), 1.4.0+) — `ok` needs it;
// a version delisted since the proof was signed fails, with the layer named in
// reasons. The registry does not check the lists, so such a proof still redeems.
// A chain whose AgenticID has no trustRegistry() (it reverts) gives false with a
// reason; a list read that fails for any other reason throws. The envelope is
// read as UTF-8, so a model or URL with non-ASCII text verifies.
// signer attribution only. Pass { task } (the TaskExchange fetchWithProof
// recorded) to also get taskMatches — the proof bound to THIS exchange's
// bytes; ok requires the match, and task: null fails closed. Hand-rolled
// fetch: pass the TaskExchange itself, not an element of taskRevealOf(...)'s
// array — for an ambiguous URL form (trailing "?") element 0 can name the
// wrong URI; verifyProof tries every candidate, so the exchange always
// matches.
// registryMatches: false (signerMatches false too) = no VerifiedFeedbackRegistry is configured
// ('no VerifiedFeedbackRegistry configured — cannot verify serve-proof') or the envelope names
// another one ('proof signed for a different VerifiedFeedbackRegistry') — a configuration
// mismatch, not necessarily a bad proof.

// 3. submit feedback. Storage and trust are split across two contracts:
// the entry itself goes to the OFFICIAL canonical ERC-8004 Reputation
// Registry (attribution = msg.sender natively, so every 8004 reader sees
// it), and the ServeProof mark goes to the local VerifiedFeedbackRegistry.
// giveFeedback bundles both. On EIP-7702-enabled environments (the attestor
// advertises a feedbackBatcher) the two calls execute in ONE atomic type-4
// transaction — the EOA delegates to the batcher and self-calls, so a failed
// attest rolls back the canonical write too, and feedbackTx === attestTx
// (already mined). Otherwise: canonical write (mined inside the call, so the
// assigned index can be read back) + attestFeedback (returned pending).
// Because that canonical entry lands first, the sequential path checks the
// proof gas-free beforehand and throws with nothing broadcast on the known
// permanent failures — a canonical write without its mark would be an
// orphaned, unverified entry. Refused: agent / submitter mismatch, a proof
// bound to another registry, a deadline already past or within 60s of the
// latest block, a proof timestamp of 0 or after its deadline, a signature that
// does not recover to the on-chain agentSeal under addresses.verifiedFeedback
// (or is an encoding the registry's OZ ECDSA rejects: not 65 bytes,
// v ∉ {27,28}, high s), you being the agentSeal, the owner, the approved
// address, an approved-for-all operator or the agent's payment wallet, and a
// proof already redeemed (isNonceConsumed). On BOTH paths a value outside
// |value| ≤ 1e9 or 0..18 decimals is refused before anything is signed
// (MAX_ABS_FEEDBACK_VALUE) — the registry marks nothing outside that bound. NOT prevented: a paused registry, a deadline
// beyond the registry's nonce retention, state changing between the check and
// the attest, and non-proof tx failures (gas, RPC) — the proof stays
// unconsumed, so retry with attestFeedback where that can help.
// A v2 proof goes to attestVersionedFeedback (VerifiedFeedbackRegistry 1.3.0+;
// on an older registry it is refused before anything is broadcast), atomically
// through a batcher that has giveFeedbackAndAttestVersioned (the SDK asks it
// gas-free once), else on the sequential path with the same preflight.
// NOTE: an agent's OWNER cannot attest feedback on their own agent — the
// verified registry rejects it (VerifiedFeedbackSelfFeedback). Feedback must
// come from a different wallet than the one that owns `agentId`. Neither can
// the agent's own agentSeal wallet or its payment wallet (getAgentWallet; same
// error). These are conformance guards, not sybil resistance: a fresh wallet
// funded by the owner or the agent still passes.
const fb = await ag.reputation.giveFeedback({ agentId, value: 5n, serveProof: proof });
// → { feedbackTx: "0x…" (mined), attestTx: "0x…" (pending), feedbackIndex: 2n }
await ag.reputation.waitForTransaction(fb.attestTx);
// full control when you want it: add valueDecimals / tag1 / tag2 /
// endpoint / feedbackURI / feedbackHash. Escape hatch: if you submitted the
// canonical entry yourself, mark it with attestFeedback(agentId, idx, proof).
// The proof should come from the interaction you are actually rating —
// capture() it during your real call, then submit. The proof's `deadline`
// is serve-time +3600s (one hour) — ample for verify + a 120s+ 0G receipt,
// but don't submit it the next day: the contract rejects expired proofs.

// read back — canonical reads return RAW 8004 feedback (the canonical
// registry is permissionless, anyone can write unverified entries there);
// the verified reads expose the TEE marks to intersect with.
const idx = await ag.reputation.getLastIndex(agentId, buyer);   // → 2n   latest index for this buyer
await ag.reputation.readFeedback(agentId, buyer, idx);
// → { value: 5n, valueDecimals: 0, tag1: "quality", tag2: "latency", isRevoked: false }
await ag.reputation.getSummary({ agentId });   // RAW summary, unscoped → all clients (SDK fills them; empty → zero summary)
// → { count: 2n, summaryValue: 10n * 10n**18n, summaryValueDecimals: 18 }
await ag.reputation.readAllFeedback({ agentId });   // filters optional; narrow with clientAddresses / tags / includeRevoked
// → [ { value, valueDecimals, tag1, tag2, isRevoked }, … ]
await ag.reputation.getClients(agentId);                        // → [ "0x…", … ]  addresses that left feedback
await ag.reputation.getResponseCount(agentId, buyer, idx, [owner]);  // → 1n   how many of the listed responders replied to buyer's feedback #idx

// verified reads — only proof-backed entries count here
await ag.reputation.isVerified(agentId, buyer, idx);            // → true
// 7702 notes: the delegation PERSISTS on your EOA between calls (that is what
// lets later feedback skip re-signing). Check it with getCode(yourAddress):
// delegated reads 0xef0100‖batcher, undelegated reads 0x. To remove it, sign a
// delegation to the zero address — the standard 7702 escape hatch. If the
// environment later advertises a NEW batcher address, your EOA keeps running
// the OLD code until the next giveFeedback re-delegates (the SDK does this
// automatically on designator mismatch). Wallets that cannot sign a 7702
// authorization at all — JSON-RPC accounts, i.e. browser/external signers
// without type-4 support — silently take the sequential two-tx path instead.
// And on a wallet with pending transactions, the authorization's nonce
// (account nonce + 1 at signing time) can be raced by a concurrent tx — the
// type-4 send then errors at the node; it is safe to simply retry giveFeedback.
// pass `task: { method, uri, reqBodyHash, respBodyHash, statusCode }` to
// giveFeedback (the receipt materials of the rated interaction — bodies stay
// private, only their hashes go on-chain) and the contract opens the proof's
// taskHash commitment, recording the URI as a TEE-VERIFIED endpoint.
// statusCode must be an integer in 100..999: the registry hashes it as 3-digit
// decimal and rejects anything else, so the SDK refuses it before broadcasting.
// `uri` is what the sealed proxy hashed: Go's r.URL.RequestURI() of the request
// as it arrived — taskHashOf(task) recomputes the commitment, requestUriOf(target)
// derives that uri from the request target you sent (a raw '|' or '^' in the path
// comes out as %7C / %5E; a bare trailing '?' is kept), and requestUriCandidates(url)
// lists the forms a fetch of `url` may have produced (Node's fetch drops a bare '?',
// browsers keep it). An intermediary that rewrites the URI on the way (normalizing
// percent-encoding, say) cannot be reproduced client-side: the reveal then does not
// open the commitment — the CLI's `call` reports that ticket as NOT banked.
await ag.reputation.getVerifiedEndpoint(agentId, buyer, idx);   // → "/hello" ("" if unrevealed)
await ag.reputation.getVerifiedSummaryForEndpoint(agentId, '/hello');  // per-interface aggregate of TEE-verified marks
// (trustless only for marks from the environment's 1.2.0 upgrade block on — contracts/DEPLOYMENT.md §6;
//  the views also count earlier marks, which carry no such guarantee: filter FeedbackVerified logs by block)
await ag.reputation.getVerifiedSummary({ agentId });            // unscoped → all VERIFIED clients (empty → zero summary)
await ag.reputation.getVerifiedClients(agentId);                // → [ "0x…", … ]  clients with ≥1 verified entry
await ag.reputation.getVerifiedIndexes(agentId, buyer);         // → [ 1n, 2n ]
await ag.reputation.getServeData(agentId, buyer, idx);          // → { dataHashes: ["0x…"], frameworkHash: "0x…" }  (verified entries only)
await ag.reputation.getServeLayers(agentId, buyer, idx);        // → { sealedHash: "0x…", harnessHash: "0x…" }  (v2 entries; zero for v1; registry 1.3.0+)

// owner responds to a feedback entry; the client who left it can revoke
await ag.reputation.appendResponse({ agentId, clientAddress: buyer, feedbackIndex: idx, responseURI: 'ipfs://Qm…', responseHash: keccak256(toBytes('thanks')) });
await ag.reputation.revokeFeedback(agentId, idx);              // → tx hash "0x…"  (only by the buyer who left it)
```

> **Data-bound reputation** (weighting a score by whether it was earned under the agent's *current* data, rather than lumping all of history like `getSummary`) is designed but **not yet in the SDK** — it belongs to the event-indexer phase.

---

## Top-level ops (not scoped to one agent)

Acknowledging the sandbox provider's version (a deposit payer's one-time signature) and funding the prepaid sandbox balance aren't agent-specific, so they sit directly on the facade.

> **Two different balances — don't confuse them:**
> - **`ag.deposit()` → the prepaid sandbox balance** (SandboxServing). The agent's **runtime / serving cost**, **pay-as-you-go**: the sandbox provider bills it per-minute while the container runs. Per depositor, not per-agent; `getBalance()` reads it; deploy preflights it (≥ 0.1 OG).
> - **A 0G account (the account way)** — when the attestor's `/config` names a `sandbox_broker`, a sandbox can instead be paid from the 0G account behind your wallet: the broker places it, the grant you sign (`sandboxGrant.allow({ payFrom: '0g-account', actions, validUntil })`, always ending, ≤ 366 days) names what the attestor may do. `ag.sandboxAccount()` says which account that is and what it has left (`null`: none stands behind this wallet); rows say the way (`payFrom`), and a refusal reaches you as `AccountRefusedError`. Nothing on this way ever tells you to deposit.
> - **`ag.agent.topUpAgentSeal(agentSeal, …)` → the agentSeal's own gas** — the agent's **operating budget**. The agentSeal is the agent's TEE-held wallet; it pays gas for **everything the agent does on chain as itself**: uploading its evolving state/memory to 0G storage, *and* — when the agent runs this SDK under its own agentSeal ([agents as owners](#agents-as-owners-nested-agents)) — its own actions like deploying sub-agents, transfers, and feedback. It's the agent's activity budget, not just "evolution gas". Funds a specific agent's `agentSeal` address.
>
> In short: **deposit = keep it running (compute); topUpAgentSeal = the agent's own on-chain activity budget (evolution + anything it does as itself).** `runtimeCosts(agentId)` reports both (`prepaidBalanceWei` vs `sealGasWei`).

```ts
import { parseEther } from 'viem';

const provider = '0x2222222222222222222222222222222222222222';  // the sandbox provider's address

// what a deposit payer acknowledges: the sandbox provider's version (TappRegistry)
await ag.ackStatus(owner);   // → { allAcked: false, missing: ["0g-sandbox-provider"] }   what `owner` still needs to ack; nothing on the 0G-account way
await ag.components(owner);  // → per-component detail from TappRegistry: [{ appId, acked, ackVersion, owner, composeHash, imageHashes, nodes }, …] — the "what am I acking" data behind ack()
const ackTx = await ag.ack();   // → tx hash "0x…", or null if nothing was missing
if (ackTx) await ag.waitForTransaction(ackTx);   // see the read-after-write note below

// prepaid sandbox balance (SandboxServing)
await ag.getBalance();                              // → 500000000000000000n   (wei; user defaults to the account, provider to the attestor /config's)
await ag.getBalance({ user: owner });               // also takes a deposit-style options object (positional still works)
await ag.getBalanceDetail();                        // → { balance, pendingRefund, refundUnlockAt } — getBalance() is the spendable part; funds mid-refund show only here
const rTx = await ag.requestRefund({ amountWei: parseEther('0.1') }); // start a withdrawal: spendable → pendingRefund, time-locked. REPLACES any pending refund (new total, lock restarts)
await ag.withdrawRefund();                          // claim it after refundUnlockAt (reverts earlier) — pays out to the wallet
const depositTx = await ag.deposit({ amountWei: parseEther('0.5') }); // → tx hash "0x…"
await ag.waitForTransaction(depositTx);
```

What a way needs acknowledged comes from the attestor's `GET /config`: with `deposit_ack_app_ids` the deposit way wants those apps and the 0G-account way nothing, without it the attestor's three `*_app_id` fields; an explicit `componentAppIds` in the config always wins. (Agent-seal gas top-up is on the `agent` namespace above.)

`agent.deploy()` / `agent.clone()` **preflight** both prerequisites (what the pay way needs acknowledged + prepaid balance ≥ 0.1 OG) and throw a synchronous, actionable error naming the missing step — pass `{ preflight: false }` to skip. The attestor enforces the same two checks at accept (HTTP 402, codes `trust_roots_not_acked` / `insufficient_sandbox_balance`).

**Read-after-write races the pending tx**: `ack()` / `deposit()` / `topUpAgentSeal()` / `attestFeedback()` are bare `writeContract` calls — they return the hash immediately, not after mining (`giveFeedback()` mines its canonical write internally but returns `attestTx` pending). Reading state right after (`ackStatus()` / `getBalance()` / `readFeedback()`) can see the pre-tx value. Each namespace has its own `waitForTransaction(txHash)` (top-level `ag`, `ag.agent`, `ag.reputation`) — await it before reading:

```ts
const tx = await ag.deposit({ amountWei: parseEther('1') });
await ag.waitForTransaction(tx);   // now getBalance() sees the new value
```

`deploy()`/`clone()`'s `{ wait: 'minted' }` already waits (for the mint, a stronger guarantee) — this pattern isn't needed there.

---

## The runtime image, framework, and iData shapes

Every agent runs on one framework, 0g-harness (`AGENT_FRAMEWORK`). The
`sealedImage` is the sealed runtime image that carries it (0g-sandbox's own
wire field for it is still called `snapshot`). **You don't pass it** at deploy,
`reset`, a first `start` or `retry`: the SDK signs the image `GET /config`'s
`frameworks[]` declares for 0g-harness (`{ name, image? }`; no image → the
default `sandbox_snapshot`), and refuses an attestor whose list does not offer
it. Pass `sandbox.sealedImage` (or `sealedImage` on reset/start/retry) only to
pin a specific image. An agent minted on a retired framework (openclaw,
hermes, prime-agent) is converted to 0g-harness at the first boot of such a
create ([framework migration](../../docs/framework-migration.md)).

**The shape of iData**: an array of `{ role, plaintext, extra }` entries —
`role` labels what the entry is for, `plaintext` is the content itself.
Deploy assembles one for you by default (the example below is exactly what
`defaultIData()` produces): a `persona` carrying the character + model
choice. It needs no `framework` entry; LEGACY(framework-migration): an iData
whose `framework` entry names a framework other than 0g-harness is refused
before signing.
WYSIWYS (What You Sign Is What You Seal): the iData you sign is byte-for-byte
what gets encrypted and minted on chain; the attestor adds/removes nothing.

```ts
iData: [
  // The persona seed; the runtime translates it into the framework's own
  // config. system_prompt is your agent's character; inference picks the
  // provider/model ('anthropic' | 'openai' | '0g-compute').
  { role: 'persona', plaintext: {
      system_prompt: 'You are …\n',
      inference: { provider: '0g-compute', model: 'claude-sonnet-5' },
    }, extra: {} },
]
```

> The walkthrough's `inference` + `name`/`description` are the
> **shortcut inputs** to this default iData — the SDK feeds them to
> `defaultIData()` to build this entry. Hand-write the full `iData`
> array only when you need to deviate (a third data entry, a custom role,
> hand-tuned plaintext).

**persona is a one-shot seed, not durable data**: the persona above is the
MINT input; once running, the sealed runtime translates persona into the
framework's own config and keeps sealing entries under ITS OWN role names
(0g-harness: `APPEND_SYSTEM.md` / `skills/` / `memory/` /
`memory-public/`; on-chain
Update replaces the whole array). Matching `role === 'persona'` against a
live agent's `intelligentDatasOf` will find nothing.

**What the attestor does NOT check**: deploy iData content is unvalidated
by design (LEGACY(framework-migration): a `framework` entry, when present,
must appear once and name a framework in `/config.frameworks[]`, which lists
0g-harness) — minting is the owner's freedom; whether the content
actually boots is the **sealed runtime's contract**. The persona seed supports
`inference.provider` of `anthropic`, `openai`, or `0g-compute` (the 0G
router). The registry also supports additional managed providers; see
[providers](./PROVIDERS.md) for credential binding and image rollout.
For the router's live model catalog:

```ts
await ag.agent.listModels();   // → ['claude-opus-4-8', 'deepseek-v4-pro', …]
```

**The model key.** `sandbox.apiKey` (and `apiKey` of `start` / `reset` /
`retry`) is stored in the agent's credential set as `model.<provider>`,
sealed to the agent ([credentials](../../docs/credentials.md#the-model-key)):
`deploy` checks the key before it signs anything and stores it as soon as
the attestor accepts the agent, without waiting for the mint
(`modelKeyStored` in the result); the attestor creates the container once
it is stored, ten seconds after the mint without one, or after a minute at
the latest, so the first boot has it (`awaitCredentials`, signed with the
deploy). `start` / `reset` / `retry` store it after their own checks pass,
before the request is signed. A store asks the owner's wallet for three
signatures (reading the stored set, the new set, the write); `deploy`'s for
two, as the new agent has no set to read. A container whose image reads
model keys from the set takes the key from there at boot, so with one
stored, a `reset` on that image needs none, and a `retry` with the
provider's key in the set can create a container. A key given without
`provider` is the 0g-compute key (`model.0g-compute`): pass `provider` for
any other provider's key. `ag.credentials.setModelKey(sealId, provider,
apiKey)` sets or replaces it at any time (three signatures, a fourth to
push it to the running agent). Without a key, 0g-harness on 0g-compute
boots and its model calls fail until one is set; with no key for the
provider in the set, the CLI asks for one for every other provider, and
the SDK refuses a create without one for a provider other
than 0g-compute.

While older images are in use, the key also travels with the request:
inside the owner-signed "create" envelope into the TEE container's
environment, of which the attestor keeps no copy.

The owner's wallet shows that envelope verbatim when it signs. When the
attestor's `GET /config` advertises `secret_env_scheme`, `start` / `reset` /
`retry` seal the key to the agent's agentSeal public key first
(`SEAL_SECRET_ENV`, ECIES; only the agent's TEE container opens it), so the
wallet prompt, the attestor and the sandbox provider see ciphertext, never
the key. A one-shot `deploy` with `sandbox` cannot do this: it signs the
envelope before the agent exists, so its key still rides in clear. To keep
a key out of the wallet prompt, deploy without `sandbox`, then call
`start(sealId, { apiKey })`. Pass `secretEnv: 'sealed'` to make any call
throw rather than sign a key in clear, or `'plaintext'` to force the legacy
`API_KEY` path (for a sealed image that predates `SEAL_SECRET_ENV`). These
legacy plaintext and v1 credentials belong only to compute. Non-compute
built-in providers require v2 owner/provider binding; dynamic routes require
v3 owner/provider/route binding and an exact image capability advertisement; plaintext downgrade is refused. Deploy those agents
without `sandbox`, persist the provider/model settings, then
`start(sealId, { provider, apiKey })` after mint.

**When your app supplies the key and the user signs.** Sealing in the
browser still means the key reaches the user's browser. Seal it on your
server instead, and hand the browser only the sealed key:

```ts
// server: a read-only client is enough (no wallet)
const ag = new AgentDNA({ attestorUrl, addresses, rpcUrl, chain });
const sealed = await ag.credentials.sealModelKey(sealId, { owner, provider, apiKey });

// browser: stores it in the agent's credential set, signing only its hash
await ag.credentials.setModelKey(sealId, provider, sealed);
// or with a new container, in place of apiKey
await ag.agent.start(sealId, { sealedModelKey: sealed });
```

`owner` must be the wallet that signs: the value is bound to it (and to the
agent, the chain and `model.<provider>`), so `sealModelKey` checks `ownerOf`
once the agent is minted, and `setModelKey` refuses a key sealed for another
agent, provider or wallet. From the set the key reaches every boot of the
agent, like the owner's own key. While older images are in use,
`sealed.secretEnv` holds the same key as they read it with the request;
`start` / `reset` / `retry` send it (it is present when the attestor
advertises `secret_env_scheme`). The request-only form, `agent.sealApiKey`
passed as `sealedSecretEnv`, still works for the request it rides and goes
away with the request path.

Every refusal on these paths throws `SecretEnvRefusedError` (exported) before
anything is signed or sent: `signed` is always `false`, and `code` names the
cause (`config_unreadable`, `scheme_unsupported`, `scheme_withdrawn`,
`pubkey_mismatch`, `owner_mismatch`, …). A caller can treat it as "nothing
left the process".

**The scheme can appear but never disappear.** The seal-or-not decision rides
a `GET /config` answer that a relaying proxy could edit, and for `'auto'` a
stripped `secret_env_scheme` would be indistinguishable from an old attestor
— the exact downgrade the sealing exists to prevent. So the SDK pins the
sighting: once a client (or, through the CLI's pin file, this machine) has
seen an attestor advertise the scheme, a later absence throws
`scheme_withdrawn` instead of falling back to a clear-text key. A deliberate
operator rollback is expressed by the caller as `secretEnv: 'plaintext'`.

**`'auto'` is transitional.** It exists so old attestors and old sealed
images keep working while the fleet upgrades. The exit path: once every
image in the fleet opens `SEAL_SECRET_ENV`, the default becomes `'sealed'`
(a clear-text key is then always an explicit `'plaintext'` choice), and the
legacy clear path is removed with the last legacy image.

## What does my agent cost to run?

```ts
// Before you even have an agent — pre-deploy planning:
await ag.agent.estimateCosts();          // pricing + cost/min (+ your balance/runway if account set)

await ag.agent.runtimeCosts(agentId);    // = estimateCosts + that agent's evolution-gas balance
// → {
//   prepaidBalanceWei:      368500000000011380n,   // owner's prepaid sandbox balance
//   sealGasWei:             0n,                    // evolution fuel (agentSeal wallet)
//   pricing: { pricePerCPUPerMin, pricePerMemGBPerMin, createFee },
//   costPerMinWei:          4000000000000000n,     // for the container spec (default 2C/4GB)
//   estimatedRunwayMinutes: 92,                    // balance ÷ cost/min
// }
// Pass { cpu, memGb } if your container spec differs. Per-agent metered
// spend needs provider-side usage records — not on chain yet.
```

## Storage paid from a 0G account

On an attestor whose `GET /config` names a `storage` block, an agent's data
can sit on 0G Storage, paid by a **card**: a sponsorship of product `storage`
to the agent's own storage account, given by any 0G account. The attestor
makes the account, whoever pays offers it a card at the 0G account service,
the attestor accepts in the agent's name; from then on every start needs a
live card that the present owner brought.

```ts
let s = await ag.storage.status('0x<seal id>');            // account, state, cap, offers…
if (!s.account) s = await ag.storage.open('0x<seal id>');  // s.account: what a card is offered to
s = await ag.storage.accept('0x<seal id>', offerId);       // once somebody has offered it one
```

The SDK does not sign in at the account service: paying is between an
application and its users' 0G accounts. The CLI does it for you with
`storage <id> card <dollars>`; the [README](./README.md) names the call for an
application of your own.

A container learns at its boot where the data goes, so a card counts from the
agent's next start. For a new agent to have its data there from the first run,
deploy it without `sandbox`, give it the card and then start it; the
[README](./README.md) has the four calls.

The amount is a ceiling per month (20 GiB per 1 USD at the storage service),
not a cut-off: once it is used up nothing new is written or read, but what is
stored already goes on costing beyond it, until 30 days after the card has
ended. When the giver ends the card, what is stored stays on the giver's bill for 30 days more and is then kept for another 30 days that nobody pays for; when the giver's money runs out, only those last 30 days remain. After that it may be erased. `listMyDeployments()` rows carry
`storage: { state, capMicros, endsAt } | null` for the CLI to list.

To pay for somebody else's agent, the giver offers (in the CLI
`storage offer <storage account id> <dollars>`) and the owner accepts
(`storage <id> accept <offer id>`, or `ag.storage.accept`).

AgentDNA pays for nobody itself. An **application** that wants its users' data
to outlive their cards pays with a card of its own: the owner signs it an
authorization of kind `operator` that names the agent and holds `settings`
([docs/delegations.md](../../docs/delegations.md)), and with it the
application's key reads, offers and accepts without the owner being there:

```ts
const s = await app.storage.status('0x<seal id>');          // `app` signs with the authorized key
if (s.state !== 'active') {
  const { account } = s.account ? s : await app.storage.open('0x<seal id>');
  await app.storage.accept('0x<seal id>', await offerCard(account!));  // offerCard: from the application's 0G account
}
```

Look at least once a day: `keptUntil` says how long data that nobody pays for
is kept. A card that the owner brought and that is still in force is theirs to
replace, also when its amount for the month is used up: the application gets
`AgentStorageError` with the code `wallet_signature_needed`, and what is stored
is still paid for then. The other way round a card of the owner's takes the
application's place as soon as their wallet signs for it. The application
raises, lowers or ends its card at its own 0G account; a second one does not
replace the first.

A clone reads its source's data at its first start and once more soon after
it, when it copies the data to its own account. Until then somebody has to pay
for the source as well: a refusal says so (`StorageRefusedError` with `whose`
other than `own`; `no_funds` and `sponsor_ending` until a new card, `sponsor_cap`
until `resetsAt`).

The wallet signs `AgenticID.Storage.v1:<seal id>:<unix>:<read|open|
accept-<offer id>>` for the attestor's routes; refusals are
`StorageCardMissingError`, `StorageRefusedError` (`reason`, `resetsAt`,
`whose`) and `StorageCardRefusedError`, whose message is the attestor's
sentence. A sign-in at the account service opens the whole 0G account of the
wallet that signs it: an application signs one only for a service it knows
itself, never for one that only an attestor's `/config` names.

## Interacting with a running agent (no console needed)

**You usually don't need the URL** — `ag.agent.client(agentId)` (and
`authenticate`/`connect`) resolve it on chain (`tokenURI` → the AgentCard's
serve `url`). Reach for `listDeployments()` when you want the URL or `phase`
explicitly. It's the **public** listing (needs `attestorUrl`, no wallet), so it
returns only non-sensitive fields; `sandboxId`, `lastProvisionError` and
`containerStatus` come back **null** (`owner` and `agentSeal` are present on minted rows — both
chain-public — which is what makes nesting visible: a child's `owner` matches
its parent's `agentSeal`). To see the withheld fields for your OWN agents (and
the `sandboxId` you
pass to `stop`/`start`), use `listMyDeployments()`, which signs with your wallet:

```ts
const me = (await ag.agent.listDeployments()).find((d) => d.agentId === agentId);
// me → { agentId, sealId, phase, url, name, createdAt } populated;
//      owner, sandboxId, lastProvisionError, containerStatus come back NULL on this
//      public listing.
// For those (and to debug a stuck deploy), list your own with the wallet:
const mine = await ag.agent.listMyDeployments();   // owner-signed; full detail
const agentUrl = me?.url;               // null until the container is provisioned
// If phase never reaches 'running' (or ends 'failed'), me.lastProvisionError
// says why — container-provision failures (e.g. "image_hash not in
// validFrameworkHashes") or mint/storage-pipeline failures (e.g. "mint
// submit: … replacement transaction underpriced" — folded in from the
// failed stage's reason).
// A 'running' agent that does not answer: read mine's containerStatus
// ({ level, reason, at }, the container's last report). phase shows a
// 'warning' as 'running'; e.g. level 'warning' with reason "owner settings
// unusable (settings: model is required)…" means the agent has no model:
// write its settings (setSettings), then pushSettingsToContainer applies them
// to the running container (a later boot applies them anyway).

// A 'failed' row is recoverable — retry() FIRST, don't redeploy (that
// orphans the already-minted identity). It re-runs the failed idempotent
// stages against the same sealId:
if (me.phase === 'failed') await ag.agent.retry(me.sealId, { apiKey });
```

When a release replaces an image, your agents on the old one keep running
through a transition period, and the owner listing marks them: `migrate` is
`{ version, framework, until, urgent, state }` (`state`: `recommended`, `soon`
in the last 7 days, `overdue` after `until`). Reset such an agent before
`until`: after it the old image may be retired, and the agent's next boot is
then refused until it is reset. `urgent` means the image may be retired sooner
(a security fix).
`ag.agent.releases()` reads the attestor's release notices (`GET /releases`):
each release's `notes` (and `notesZh`) and the images it replaces.

```ts
const toMove = (await ag.agent.listMyDeployments()).filter((d) => d.migrate);
for (const d of toMove) console.log(d.agentId, d.migrate!.until, d.migrate!.state);
const [latest] = await ag.agent.releases();   // newest first
```

- **`GET {agentUrl}/hello`** — public identity card: who I am, my owner, and
  the surface I expose. Buffered responses carry a signed `X-Agent-Proof`
  (a framework route's SSE stream doesn't — a signature needs a complete
  body; an `/api/*` service's SSE is buffered, then signed). Or
  let the SDK do the fetch + proof check in one call:

  ```ts
  const { hello, verification } = await ag.agent.sayHi(agentUrl);
  // hello → { agent, owner, public_url, message, services, routes }
  // verification → { ok, signerMatches, notExpired, dataOnChain, registryMatches, taskMatches, reasons }
  // sayHi passes the /hello exchange as the task, so the services list it
  // returns (transport included) is bound to the bytes you received, not
  // just attributed to the signer.
  ```

  The card carries two declared surfaces:
  - `services` — the agent's own registered endpoints (exact `/api/*` paths):
    `{ path, method, description?, input_example?, transport? }`. Plain HTTP against these;
    each response is proof-signed when the runtime has a validator configured
    (that is what you `capture()` and rate).
    `transport: "mcp"` marks an MCP server endpoint (JSON-RPC over POST) —
    mount the path in an MCP client rather than plain-calling it.
  - `routes` — the framework's declared prefixes:
    `{ prefix, kind?, auth?, signed, description? }`, e.g. a `kind:"chat"` API
    at `/v1/` (auth `bearer`). `auth` tells you how to present the owner token;
    `signed` says whether responses on that route carry an `X-Agent-Proof`;
    `description` is one plain sentence on what the route is for. 0g-harness
    declares `chat` and `responses` routes, plus `tasks`, `inbox`, `files`
    and more. A framework could declare a UI route, but none currently do.

- **`ag.agent.client(agentId)`** — one handle (`AgentClient`) for every caller.
  Whether it can do owner ops is inherited from `ag`, exactly like `ag`'s
  account gates chain writes: an `ag` with an owner key gets `chat`/`chatStream`
  (the owner token is minted on demand and re-minted if the agent rotates it —
  you never pass or refresh a token); a read-only `ag` gets a public client
  (`fetch`/`fetchWithProof` against the agent's `/api/*` services). One
  argument — an `agentId` OR an `agentUrl`, whichever you have; the SDK fills
  in the other half: an `agentId` resolves the URL on chain (`tokenURI` → the
  AgentCard's serve `url`, no attestor); an `agentUrl` reads the agent's signed
  `/hello`, whose `X-Agent-Proof` envelope carries the agentId — so a URL alone
  is enough (owner ops still gated on `ag` having a key). That needs the proof:
  where the runtime has no `VERIFIED_FEEDBACK_ADDR`, `/hello` is unsigned, so
  pass the `agentId` instead — or keep the URL and add the id as a hint,
  `client(agentUrl, { agentId })`: it is used when `/hello` carries no proof,
  must match the envelope's id when it does, and is bound to the URL on chain
  like a discovered id. An `ag` with a key that still ends up with no agentId
  gets a public handle and a console warning, never a silent downgrade.

  **Opening an agent you already know.** Resolving an agent from its id takes
  several chain reads one after another. With its URL in hand (a
  `listMyDeployments` row), pass it: `client(agentId, { known: { url } })`
  reads the agent's `/hello` and its two on-chain facts at the same time and
  accepts the URL when `/hello` is signed by the agent's on-chain agentSeal,
  the signature covers this very answer, and the answer names this address as
  the agent's `public_url`: a host that passes the agent's `/hello` on is not
  taken for the agent.
  The handle's `identity` holds the two facts (`sealId`, `agentSeal`). Pass
  them back, `{ known: { url, ...identity } }`, and the agent opens and signs
  the owner in without a chain read; when the `agentSeal` no longer matches,
  both are read again. When the URL answers but is not signed by the agent, the handle
  is resolved from the chain as without `known`; when it does not answer,
  `client` rejects.

  **Multi-window clients: the single-driver seat.** The container admits ONE
  driving client at a time (WeChat login semantics — configuration is global,
  so two windows steering one agent silently fight). Pass a stable random id
  as `client(agentId, { instanceId })`; it rides every chat request as
  `X-Client-Instance`. The first id to speak takes the seat; a different id
  gets **HTTP 409** (`"in use by another client since …"`) until it takes the
  seat over with `ag.agent.claimAgent(serveBase, agentId, instanceId)`
  (owner-signed; always wins — the displaced window learns on its next
  message). Omit `instanceId` and the gate ignores you entirely: it is
  self-collision protection among your own windows, deliberately not a
  security boundary. The seat lives in proxy memory; a container restart
  clears it.

  ```ts
  const agent = await ag.agent.client(agentId);
  // agent.routes / agent.services — the declared surface (same as /hello)

  // THE CONVERSATION IS SERVER-HELD (CONVERSATION.md): the agent persists
  // its one conversation in the container and resumes it across framework
  // restarts — a client may send only the
  // current turn on the stateful responses door, and history it does send
  // there is ignored where the store supplies it. The raw chat route below
  // takes an OpenAI-shaped messages[] and reads only its newest user message.
  // `ag.agent.clearConversation(base, agentId)` (CLI `/clear`) wipes it
  // without a reset; chain-tracked memory is untouched.
  // `ag.agent.compactConversation(base, agentId)` (CLI `/compact`) keeps it
  // but has the framework summarize the older part now (a runtime without
  // compaction answers 501). One or more model calls — it can
  // take minutes, longer than Node's fetch waits for an answer (300s); the
  // compaction finishes anyway, and the runtime log has the outcome. HTTP 409
  // is "not now", nothing changed (a compaction or a turn already running, the
  // framework busy, or a reused signature: retry later).

  // `ag.agent.restartRuntime(base, agentId, 'harness' | 'sealed', instanceId?)`
  // (CLI `/restart`) restarts one layer of a 0g-harness runtime in place: the
  // harness process (conversation and disk stay), or sealed itself — the loader
  // starts it again and the agent is away for about one start. Either applies
  // the owner's version picks and the trust registry's lists. 202 once under
  // way; 501 where there is no such restart (other frameworks, an image without
  // the loader), 503 while sealed is still starting, 409 for a reused signature
  // or a displaced window.

  // `ag.agent.mergeUpstream(base, agentId, instanceId?)` (CLI `/merge`) starts
  // an upstream merge on a clone's container: it checks CloneGate's
  // mergeAllowed, pulls the source's current version and merges it three-way
  // with the clone's own content — the agent merges what both sides changed,
  // as a 0g-harness task whose questions show in the task list — then commits
  // the result in one update. It returns the merge's first status;
  // `ag.agent.upstreamMergeStatus(base, agentId)` reads the current or last
  // one, null before any merge on this container: { mergeId, state, reason?,
  // sourceAgentId?, taskId?, summary?, note?, units?: { auto, agent },
  // deferred? (the units a committed merge left for the owner), startedAt,
  // updatedAt }, state checking → pulling → merging → applying →
  // committed | nothing-new | failed. 409: a merge already runs (the thrown
  // error's message ends with the agent's answer, whose `merge` is the
  // running merge's status), a reused signature, or a displaced window;
  // 400 unsupported_framework: not 0g-harness; 404: a runtime from before
  // upstream merge.

  // `ag.agent.signatures(base, agentId, { after })` (CLI `/signatures`) reads
  // what the agent signed as itself and what the runtime refused, oldest
  // first, whichever way the agent reached its sign socket: a message's hash
  // and start, a typed-data digest and domain, a transaction's hash, chain,
  // target, value, nonce and selector. The runtime keeps the last 1000.
  // 0g-harness agents only; the other frameworks keep no record (HTTP 404).

  // Chat — present ONLY if the agent declares a chat route AND this ag has a
  // key. Streams under the hood (`stream: true`), so a long reasoning turn
  // keeps bytes flowing and never trips an idle-timeout hop in front of the
  // agent; the full completion is reassembled and returned. The chat route is
  // the owner↔agent steering channel and is NOT signed (no `X-Agent-Proof`) —
  // reputation comes from the agent's own `/api/*` services, not from talking
  // to your own agent.
  // `model` is the framework's own selector, not an LLM name; 0g-harness
  // ignores it, so leave it out.
  if (agent.chat) {
    const { choices } = await agent.chat([{ role: 'user', content: 'What can you do?' }]);
    // choices[0].message.content — a real inference reply
  }

  // Live-typing variant — same conditions as chat; yields each content delta:
  if (agent.chatStream) {
    for await (const delta of agent.chatStream([{ role: 'user', content: 'Hi' }]))
      process.stdout.write(delta);
  }

  // General escape hatch — works for any declared path; attaches the bearer
  // token automatically when the matched route asks for it (and the ag can auth):
  const r = await agent.fetch('/v1/models');
  // …or capture the serve-proof in one call (the agent's /api/* services):
  const { response, proof } = await agent.fetchWithProof('/api/summarize', { method: 'POST', body });

  // Owner-only: read the agent's OWN process log (the framework subprocess's
  // stdout/stderr, served at /log/agent). Present only when this ag holds the
  // owner key — like chat, except it signs the wallet on every call (a fresh
  // URL-bound `0GSealLog` owner signature), so a shared token isn't enough.
  if (agent.logs) {
    const tail = await agent.logs({ tail: 200 }); // last 200 lines; omit for the whole log
    console.log(tail);
  }
  ```

  The presence of `chat` / `chatStream` is itself the capability signal. Being
  the actual owner is verified only when an owner op runs (chat throws for a
  non-owner); `/hello` and `/api/*` work regardless. Nothing is synthesized —
  the SDK reflects only what the agent declared.

- **`authenticate` / `connect`** are opinionated shortcuts over `client()`:
  `ag.agent.authenticate(agentId)` mints the owner token up front (so a
  non-owner fails right there, not at first chat) and requires a wallet —
  with an `agentUrl` it takes the same `{ agentId }` hint as `client()`, under
  the same checks, and without one an unsigned `/hello` is an error that says
  so;
  `ag.agent.connect(agentId | agentUrl)` is an explicit **public** handle
  (never attaches a token) for a third party calling `/api/*` and capturing the
  proof:

  ```ts
  const pub = await ag.agent.connect(agentId);               // no wallet needed
  const { proof } = await pub.fetchWithProof('/api/summarize', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body,
  });
  if (proof) { /* verify it, or submit it as on-chain feedback */ }
  ```

One behavioural difference worth knowing before you build a chat UI: the
`/v1/chat/completions` of **0g-harness** is OpenAI-*shaped* but not
stateless. The harness keeps the conversation and reads only the **newest
user message** of the `messages` array you send
([CONVERSATION.md](../../sealed/CONVERSATION.md), invariant 6). So `chat()`
and `chatStream()` work unchanged, but re-sending an edited history does not
rewind or branch the conversation.

**0g-harness** agents also work on their own.
With the owner's `toolJobs`, `subagents` or `schedule` switches on (the
settings document's `others`), a 0g-harness agent runs commands and read-only
subagents in the background and sets itself reminders. When one finishes or
comes due while the agent is idle, the agent opens a turn that no message
asked for, and its words go to the agent's inbox. The handle exposes that
surface. Each method is present only when `/hello` declares its kind
(`inbox`, `events`, `tasks`, `schedules`) and the handle holds the owner key:

```ts
const box = await agent.inbox!();      // { data, unread, read_through, cursor }: unread messages, oldest first
await agent.ackInbox!(lastSeq);        // the read position is the agent's: every client sees the same unread count

// The live feed: resumes from the last event after a cut or a stall, and
// runs until the signal aborts.
for await (const e of agent.events!({ after: box.cursor, signal })) {
  if (e.type === 'inbox.message') { /* e.data: an AgentInboxMessage */ }
  if (e.type === 'reset') { /* the agent could not serve the position: re-read the inbox */ }
}

const running = await agent.activities!({ status: 'active' });
// every turn (yours and the agent's), command (bash-<hex>) and subagent (its session id, a UUID):
// actor = who does the work (agent | subagent), trigger = who asked
await agent.activity!(running[0].id);     // a finished subagent's entry includes its answer
await agent.stopActivity!('bash-2');      // a turn is cancelled, a command or subagent is killed
// 0g-harness 0.2.1 on (features.steps): how a turn went, and what a command printed
const st = await agent.activitySteps!(running[0].id, { maxChars: 2000 });
// st.steps: { step, duration_ms, model, usage, text?, tool_calls: [{ tool, arguments, result? }] }, text fields clipped at maxChars
const out = await agent.activityOutput!('bash-2', { from: 0 });   // { text, next, lossy? }; read on from out.next
await agent.taskSteps!('task-…');         // every turn of a task, with its steps
// While a turn runs, chatStream's onActivity(label, detail) gets detail.tool and detail.arguments for a
// call, detail.result ({ is_error, text, chars, truncated? }) for its result
await agent.features!();                  // what the runtime serves: { turn_effort, steps, … }, or null
await agent.stopAllActivities!();         // everything running
// tasks/taskInfo/stopTask/stopAllTasks are the deprecated names of these; "task"
// is kept for zgh-style tasks (a unit of work with its own session and outcome)
await agent.schedules!();              // { enabled, data }: the reminders the agent set for itself
```

A 0g-harness owner's `others` section also picks the agent's web search service
(`webSearch`: the 0G router by default, or OpenAI or Anthropic) and the further
models its subagents may run on (`subagentModels`, `subagentDefault`); each is
paid with the model key or a named owner credential, never a key the agent
holds. sealed's harness adapter README lists the fields; the CLI checks their
shape before signing.

A 0g-harness agent also takes **images and files** from its owner. Images ride
a message: `chat` / `chatStream` take `images: [{ mediaType, data }]` (PNG, JPEG,
WebP or GIF, base64; at most 8 per message, 10 MiB each, 32 MiB together),
sent on the last user message in the transport's own shape. Whether the model
sees them is what the provider's model list says (the 0G router's
`architecture.input_modalities`: glm-5.3 takes text only, glm-5.3-flash images
too); the owner's `others.modelImages` overrides it. A model that cannot view
images gets each one saved as a file in the agent's file inbox `~/inbox` instead; the
`onNotice` callback receives `{ imagesSavedAsFiles: [paths] }`. An image may
carry its file name (`{ mediaType, data, name: 'flag test.png' }`): the SDK
sends it as the part's `filename` when the agent's `GET /v1/harness` lists
`features.image_names` (asked once per client), so the saved file keeps that
name instead of `image-<ms>-<n>.png`; elsewhere the name is left out. Any other file
goes through `uploadFile(name, bytes)` (present when `/hello` declares kind
`files`; at most 25 MiB): it lands in `~/inbox` under a new name, never over
an existing file, and returns `{ path, bytes }` — name the path in your
message. Both live in the container only: a reset loses them.

**Steering a running turn** (0g-harness, present when `/hello` declares kind
`steer`): `agent.steer(text)` puts the owner's word into the turn that is
running now; the agent reads it before that turn's next model call — when the
current model answer or tool call finishes, not in the middle of a long
command. It returns `{ merged: true, id, turn }`; with no owner turn running
it is queued as an ordinary turn instead, `{ merged: false, queued, reason }`.
`agent.steerState(id)` tells what became of it: `pending`, `merged` (read in
`turn`), `turn` (the turn ended first, so it opened `turn`, an owner turn of
its own) or `dropped` (an interrupt came first).

The way back: the agent puts files for its owner in its `~/outbox`.
`listFiles(dir?)` lists them (`'outbox'`, the default, or `'inbox'` for the
owner's own files), newest first, as `{ name, bytes, mtime, sha256? }`;
`downloadFile(dir, name)` returns one file's bytes (at most 50 MiB; one flat
name, no leading dot). A turn that leaves files new or changed in the outbox
says so: `onNotice` receives `{ outboxFiles: [names] }` when the turn ends.
`deleteFile(dir, name)` removes one (`'deleted'`, `'missing'`, or
`'unsupported'` from a runtime without the delete route). The methods share
the `files` route; an agent whose runtime predates downloads answers with an
error saying so. The outbox lives in the container only, like the file
inbox, and the runtime removes files older than 30 days from both and keeps
the file inbox under 1 GiB. The file inbox `~/inbox` is not the message inbox
(`inbox()`, what the agent said in turns it opened itself).

## Agents as owners (nested agents)

An agent inside a sealed container can run this SDK **as itself** — deploy
child agents, transfer, leave feedback — without ever holding a private
key. The agentSeal key lives only in the sealed Go process; the agent
requests signatures over the container's unix sign socket
(`SEAL_SIGN_SOCK`: personal_sign / typed_data / transaction). The official
adapter wraps that socket as a viem Account:

```ts
import { AgentDNA } from '@0gfoundation/0g-agentdna';
import { sealAccount } from '@0gfoundation/0g-agentdna/seal';   // node-only subpath

const ag = await AgentDNA.fromAttestor(url, { account: await sealAccount() });
// address auto-discovers from $AGENT_SEAL, socket path from $SEAL_SIGN_SOCK
```

**Compatibility contract**: no SDK method ever requires a raw private
key — all signing (EIP-191 envelopes, EIP-712, transactions) flows through
the viem `Account` interface, and future methods are bound by the same
rule. Any Account-shaped signing backend is a first-class owner.

(The adapter absorbs the socket-protocol details for you: the two
message-signing shapes, the EIP-712 format mismatch, tx field conversion,
and throwing on unsupported tx types rather than mis-signing. See
`src/seal.ts` if you want the specifics.)

Notes for in-container use: the adapter speaks `node:http` over the unix
socket (global fetch can't), hence the node-only subpath; fund the
agent's own wallet first (`topUpAgentSeal` — that's what evolution gas is
for); and remember the sign socket signs whatever personal_sign / typed-data /
transaction payload the agent forwards — the agent is the gatekeeper for
those bytes (sealed/TRUST_MODEL.md).

One invariant is mechanical: the socket never offers raw-hash signing or
EIP-191 version 0x00 signing. Its preimages are only `0x19 0x45`
(personal_sign), `0x19 0x01` (typed data), or a transaction it encodes
itself from fields, and `sealAccount()` exposes no `sign({ hash })`. Serve-proofs
are signed over a `0x19 0x00` digest (see [Advanced](#advanced)), so an agent
cannot forge serve-proof contents through the socket. It can still obtain
**genuine** proofs by calling its own proxy (e.g. loopback `:8080`) with an
`X-Client-Address` it controls. That is the documented sybil class, and the
digest change does not close it.

## Addresses

Contract addresses are a **deployment artifact, not baked into the SDK** — an RPC + these addresses fully determine the target contracts, and keeping them out of the library means a proxy upgrade or redeploy can't silently stale a bundled constant.

**Source of truth: the attestor's `GET /config`** — `AgentDNA.fromAttestor(url)` reads it and fills every address for you, so pointing `attestorUrl` at an attestor selects its deployment set. Several canonical-bound deployments run in parallel: on 0G mainnet (`chainId 16661`, served by `https://agentdna.0g.ai`) and on 0G Galileo Testnet (`chainId 16602`, e.g. `https://agentdna-testnet.0g.ai`). To wire addresses manually instead, copy the set into a `ContractAddresses` object (shape above), or load them from your own config/env.

The stable protocol-level constants **are** exported: `ZERO_G_TESTNET` / `ZERO_G_MAINNET` (viem chains), `RPC_URL`, `CHAIN_ID`, `RECEIPT_WAIT`.

## Notes

- **Serve-proof binding.** On-chain attribution is `msg.sender` at the canonical `giveFeedback`, and `attestFeedback` requires the same wallet; each proof also carries a `submitter` (the redeemer, echoed from the `X-Client-Address` request header) — the only address allowed to redeem it, so a proof can't be front-run by another submitter — and its signature is bound to exactly one VerifiedFeedbackRegistry (see [Advanced](#advanced)). Still treat proofs as sensitive regardless of transport — the serve scheme is deployment-specific (dev proxy is plain http; the hosted environment is https).
- **0G receipt timing.** `waitForTransaction` is tuned for 0G (120s timeout + retries). If it still times out, the tx likely landed — confirm by reading state.
- On-chain types: `value`/`summaryValue` are `int128` (bigint), `feedbackIndex` is `uint64` (bigint).

## Advanced

Raw ABIs (`agenticIDAbi`, `trustRegistryAbi`, `canonicalReputationAbi`, `verifiedFeedbackAbi`, `feedbackBatcherAbi`, `cloneGateAbi`, `standardCloneAuthorizerAbi`, `tappRegistryAbi`, `sandboxServingAbi`), serve-proof primitives (`buildServeProofMessageHash`, `buildServeProofSigningHash`, `signServeProof`, `verifyServeProofSignature`, `serveProofLayers`, `SERVE_PROOF_VERSION`, `SERVE_PROOF_V2_TAG`, and for the `taskHash` commitment `taskHashOf`, `requestUriOf`, `requestUriCandidates`) and trust-registry reads (`trustRegistryOf`, `isListed`, `listedHashes`, `TRUST_KINDS`) are exported.

**Serve-proof canonical digest** (for independent verifiers): two hashes.
The inner `proofHash` is
`keccak256(abi.encode(block.chainid, identityRegistry /* verifyingContract */,
submitter, agentId, timestamp, deadline, taskHash,
keccak256(abi.encodePacked(dataHashes)), frameworkHash))` — deadline is
timestamp + 3600. `chainId` + `verifyingContract` (the AgenticID address the
reputation registry is anchored to) give cross-chain / cross-deployment
separation, and `submitter` binds the proof to the single address allowed to
redeem it. The agentSeal signs the EIP-191 **version 0x00** ("data with
intended validator") digest of it:
`keccak256(0x19 ‖ 0x00 ‖ validator ‖ proofHash)`, where `validator` is the
VerifiedFeedbackRegistry **proxy** address as 20 raw bytes. On chain that is
`MessageHashUtils.toDataWithIntendedValidatorHash(address(this), abi.encodePacked(proofHash))`.
It is **not** personal_sign: a personal_sign (`0x19 0x45`) signature over
`proofHash` is rejected, and nothing falls back to it. `buildServeProofMessageHash` /
`buildServeProofSigningHash` are the TS implementation; the Go side lives in
`sealed/internal/proxy/`. `npm run test:kav` pins both hashes to the
known-answer vectors the contracts and sealed also assert.

That is v1, the proof without a `version`. A v2 proof (`version: 2`, signed by
0g-harness agents on the layered runtime) opens its preimage with a tag and
adds what each layer ran, under the same 0x00 wrap:
`keccak256(abi.encode(keccak256("AgentDNA.ServeProof.v2"), chainId,
identityRegistry, submitter, agentId, timestamp, deadline, taskHash,
keccak256(abi.encodePacked(dataHashes)), frameworkHash, sealedHash, harnessHash,
keccak256(bytes(inferenceURL)), keccak256(bytes(model))))` — 14 words against
v1's 9, so neither signature verifies as the other. The builders, `signServeProof`
and `verifyServeProofSignature` pick the digest by the `version` field (pass
`version: 2` and the four layer fields for v2); the registry redeems v2 through
`attestVersionedFeedback` (1.3.0+). `npm run test:kav` pins the v2 vector too. The sealed proxy
learns the validator from `VERIFIED_FEEDBACK_ADDR` (injected by the attestor)
and echoes it as the envelope's `validator` field (diagnostics only, not part
of the on-chain tuple); when that variable is unset, malformed or zero — or
the registry's `getIdentityRegistry()` is not the container's AgenticID — it
emits no `X-Agent-Proof` at all.

To verify with the exported primitive, pass the domain explicitly —
`verifyServeProofSignature(proof, expectedSigner, { chainId, verifyingContract, validator })`.
`submitter` is read from the proof; the proof's own `validator` field is not
consulted, so pass the registry you will redeem at. A missing, malformed or zero
`validator` returns `false`. `BuildServeProofHashParams` (used by
`buildServeProofMessageHash`) requires `chainId`, `verifyingContract`, and
`submitter` alongside the service fields; `BuildServeProofSigningHashParams`
(used by `buildServeProofSigningHash` / `signServeProof`) adds `validator`.

`signServeProof`'s callback receives the **final** `0x19 0x00` digest
(the `buildServeProofSigningHash` output), so sign it raw — don't wrap it:

```ts
// correct — raw sign of the final digest
const signed = await signServeProof({ ...fields, validator: verifiedFeedbackAddr }, (hash) => account.sign({ hash }));
// WRONG — account.signMessage({ message: { raw: hash } }) produces the
// personal_sign (0x19 0x45) form, which the registry rejects on purpose.
```

**0.2.0 is a hard cut.** SDK 0.2.0 verifies only the version-0x00 digest,
matching VerifiedFeedbackRegistry 1.2.0. Proofs from sealed images built
before it (personal_sign) no longer verify, locally or on chain; a running
agent picks up the new image only through an owner-signed reset.
`signServeProof` and `verifyServeProofSignature` now require a `validator`.

The per-contract clients (`AgenticIDClient`, `ReputationClient`, `SandboxClient`, `AttestorClient`, `ServeSession`) are the internal building blocks behind the namespaces.

## CLI: `0g-agentdna`

The package ships a CLI — no separate install, zero extra dependencies. Bare `0g-agentdna` opens an **interactive shell** (Claude-Code style) at its manager prompt; `doctor`/`status`/`list`/`settings`/`cred`/`providers`/`releases`/`update` are scriptable one-shot commands. A word of the shell's own (`0g-agentdna login`, `whoami`, `deploy`, …) is refused with where to type it (run `0g-agentdna`, then type it there); any other word is an unknown command, with the nearest command named when it looks like a typo.

```bash
npm install @0gfoundation/0g-agentdna
npx @0gfoundation/0g-agentdna          # interactive shell
npx @0gfoundation/0g-agentdna 286      # jump straight into agent 286's session
npx @0gfoundation/0g-agentdna --help
```

For the old CLI update path and automatic local-config migration, see
[migration](./MIGRATION.md) ([中文](./MIGRATION.zh.md)).

### Interactive shell

Two levels. The **manager** (`0g-agentdna>`): `list` (the same columns as `0g-agentdna list`, fitted to the terminal, `⇄ #<agentId>` on agent-owned agents, an agent without an agentId yet shown by its sealId prefix, `*` marks your wallet's agents), `use <agentId|sealId>` (enter an agent's session in **any** phase; an agent still being minted is entered once it has its agentId), `hello <id> [full]` (any agent's public /hello: identity, proof check, services one per line and owner routes on one line by kind; `full` prints every field — with a wallet configured it also banks a rating ticket), `call <id> [path [json-body]]` (use an agent's registered public service as a client; bare `call <id>` lists its services; the response banks a rating ticket), `rate <id> [score] [/endpoint]` (rate an agent on-chain, spending a ticket banked by call/hello — no interaction, no rating; owners cannot rate their own agents), `deploy` (provider → model wizard: a listed number or name, anything else asked again), `start`/`stop`/`reset <id>` (not on an agent still deploying), `settings <id> [key=value …]` (show or change the agent's configuration document), `balance` / `deposit [og]` / `withdraw [og]` (prepaid sandbox account; an amount is checked before any transaction, a bare `deposit`/`withdraw` asks for it with no default — Enter cancels — and `withdraw <og>` asks before restarting a pending refund's time lock), `ack`, `status <id>` / `doctor` / `providers` / `releases` (the one-shot commands), `login [provider]` (guided setup: attestor URL → owner key → each provider's model key → the default provider for new agents; each answer is checked before it is saved and asked again when wrong, Enter keeps the current value, keys echo `*`), `whoami` (bare Enter does the same), `quit`. Errors are one or two plain lines with a remedy typed at that prompt.

The **session** (`agent 286 ›`): type to chat — **Esc / Ctrl-C interrupts the turn in flight** (the runtime cancels server-side on every bundled framework) and also cancels a `/start`//`/reset` wait. A message can span lines: a multiline paste stays one message (shown as pasted, sent with the next Enter); a single slash command stays a command when pasted, including when only its arguments are pasted or it ends in a newline, and a line ending in `\` or Option/Alt+Enter goes on to a new line; Backspace at the start of a line joins it to the line before, and Ctrl-C or Esc with text in the box clears it, all its lines. On a terminal the session is drawn with Ink like Claude Code's input area: the `❯ ` input line between two rules at the bottom, a footer under it (it also says when the agent is not running, and the way out: `stopped — /start`; a bare Enter re-reads the phase and prints nothing), a status line above it during a turn (`⠹ running a command… (14s · Esc to stop)`, with `2 notices · 1 new file` at its right), the messages sent during the turn waiting above that, and the transcript scrolling above all of it — your messages as `❯ text`, replies, command output, notices, and one summary line per turn for the agent's tool calls (`· ran 3 commands, read a file`); what you type stays in the box and can be edited while the agent replies. `AGENTDNA_INK=off`, a terminal under 30 columns or 12 rows, CI, or an `ink` package that does not load keep readline's prompt line, which stays on screen during a turn (`agent 286 (replying, Esc stops) › `) with the reply printing above it. On a 0g-harness agent a message you finish while the agent is working goes into the running turn of owner-chat (`agent.steer(text)` over `POST /v1/steer`): the agent reads it before the turn's next model call — shown as waiting for the agent until then (in the framed view it then moves into the transcript as your message; at readline's prompt `waiting for the agent: …`, then `↳ read by the agent: …`) — not in the middle of a long command; if the turn ends first, the agent answers it in the turn after (several such messages may be answered together) and the CLI follows it; an empty Enter waits for the next turn, and Esc stops the turn, the turns that would answer what was inserted and not read with it; those messages, and the ones queued, come back to be edited as one (a command that waited runs next, on its own). Which inserted messages come back is what the agent says after the stop: the ones it dropped (0g-harness drops them with the turn); one it read just before the stop prints as read; one an older 0g-harness still holds — it gives those to its next turn — is listed under `(not put back — …)` and stays out of the box, so it is not sent twice. A command alone on its line during a turn never goes to the agent: one that only reads (`/files`, `/tasks`, `/inbox`, `/hello`, …) runs at once, any other when the turn ends; Tab completes it. A turn that ends with no text because the model's output budget ran out says so (`no answer: …`); a failed turn says in one line whether the model service failed, the model is overloaded (try again for both), or what the error says (with `/agentlog`). Tab queues what you typed instead (shown as next turn, sent as your next message when the turn ends; Esc puts it back to edit, without blank lines), and ↑ on an empty prompt takes the newest queued entry back to edit. Option+Enter needs the Option key to send Meta: in macOS Terminal, Settings → Profiles → Keyboard → "Use Option as Meta key"; in iTerm2, Profiles → Keys → Left Option key: Esc+. Other questions take one line: several pasted lines are not their answer, and a paste does not answer a yes/no question or one that signs. Piped input stays one line per command. Slash commands: `/hello [full]` `/balance` `/topup [og]` `/stop` `/start` `/reset` `/settings [key=value …|versions]` `/think [level]` `/clear` (wipe the agent's conversation and start fresh — chain-tracked memory is untouched, unlike `/reset`) `/compact` (keep the conversation but have the framework summarize its older part now — 0g-harness, and openclaw 2026.7.1 or later; one or more model calls, can take minutes) `/restart harness|sealed` (0g-harness: restart one layer of the runtime in place) `/activities` `/tasks` `/result [id]` `/steps [id|task-…] [full]` `/output <id>` `/cancel [id|all]` `/inbox [all]` `/schedules` `/attach [path …|clear]` (0g-harness: files and images for your next message — an image goes with it, any other file is uploaded to the agent's file inbox `~/inbox` first and the message names its path) `/files [inbox]` (0g-harness: the files the agent left for you in its `~/outbox`; with `inbox`, the ones you sent) `/download <name> [path]` (0g-harness: save one locally, never over an existing file) `/agentlog [n]` `/startuplog [n]` `/back` (alias `/unuse`) `/quit`. The framework (used by `/reset` and the chat model selector) is picked by you from the attestor's list — never guessed. On a 0g-harness agent, what the agent says on its own (a notice: a background job finished, a reminder came due) prints above the prompt as it arrives, and what came while you were away prints when you enter (`/inbox` or `/notices` lists them); a task's question or action prints as the agent records it, with `/tasks show <id>` and `/tasks input <id> <answer>`, and a run that stopped without a result says so; a browser hand-off from any of the agent's turns (a task's too) opens its standby page as one in your own turn does; files it leaves in its `~/outbox` are saved by themselves to `~/agentdna/<agentId>/outbox` on a terminal and, on runtimes with revision acknowledgements, removed from the agent's outbox once that version is verified (`/files auto off` stops that), and the status line (or, at readline's prompt, the prompt) counts what waits (`2 notices · 1 new file`); `/activities` lists every turn, background command and subagent with who did it, `/cancel <id>` stops any of them and `/cancel all` everything running. On the other frameworks `/inbox` and `/schedules` say the agent has none.

Configuration persists under `~/.config/0g-agentdna/` — `config.json` (attestor URL), `credentials` (owner key + provider-scoped inference keys, JSON, chmod 600), and `proofs.json` (the **rating-ticket jar**, chmod 600): serve-proofs banked by `call`/`hello`, spent by `rate`. Ticket physics: they expire ~1 hour after the interaction (the sealed proxy sets the deadline; the chain enforces it), are single-use, capped at 5 per (agent, wallet) pair, and are redeemable ONLY by the wallet named in the proof's `submitter` — a leaked jar is useless to anyone else. `rate` checks a ticket on what the registry checks — expiry and the signature — and discards one that fails on its own merits (bad signature — e.g. one banked from a pre-1.2.0 sealed image — or expiry), but keeps one that fails only because no VerifiedFeedbackRegistry, or a different one, is configured on this side. A ticket whose data hashes the agent has since replaced (it commits state drift every 30 s) still redeems — the registry records the version that served you without comparing it to current chain state — so `rate` only notes it and goes ahead. The `AGENTIC_*` environment variables always override the files, so CI and one-off runs need no disk.

The CLI checks output files on entry, after replies and every 30 seconds. Automatic saves go to the client home under `~/agentdna/<agentId>/outbox/`; a wrapper that changes the process home changes that location too. Manual `/download <name>` defaults to the current working directory, or accepts an explicit destination. Manual downloads leave the remote file available for another download. The automatic saver acknowledges the SHA-256 of the saved copy. A runtime with this capability removes only those bytes. An older runtime keeps its copy. If the agent has already removed the file, `/download <name>` reports the most recent verified local copy, including a collision suffix such as `-1`. Failed downloads and remote cleanup retry with backoff from 30 seconds to 5 minutes. Cleanup verifies that the saved local file still has the expected bytes and hash; a missing or edited local copy is kept on the agent. `/files auto off` suspends both automatic saving and cleanup.

`/result` and `/cancel` accept quoted IDs, including an inline-code ID copied from Markdown; `/sessions switch` accepts a quoted title. Short activity IDs search up to the runtime's latest 500 entries. Use the full ID for an older record. A stopped hosted service stays in `/hello` for release audit with its `state`, and is omitted from the CLI's service picker and SDK MCP discovery until running again.

`npm run test:cli-e2e` runs real CLI PTYs against local HTTP/JSON-RPC/SSE fixtures (macOS/Linux, Python 3 and Node required). It uses a public test wallet, isolated files and no real model or transactions. Pass `NODE_BINARY` to test another installed Node; `python3 test/cli-e2e.py --output-dir <directory>` retains terminal traces and per-case results after building.

### Diagnostics subcommands

| Command | What |
|---|---|
| `doctor` | Checks every deploy prerequisite — attestor reachable, RPC, wallet, gas, the sandbox provider's version acknowledged (a deposit payer's), sandbox balance ≥ 0.1 OG — and prints a remedy per failing item. Exit 0 when all green, 3 otherwise. |
| `status <agent>` | One agent's full picture: phase, all three coordinates (agentId / sealId / agentSeal), failure reason (`--json` also carries the container `url`). `<agent>` is a decimal agentId **or** a `0x…` sealId — the CLI converts between them. When a failed deployment's reason is withheld from the public listing (#64), a configured key makes the CLI fetch it via the owner-signed listing automatically. |
| `list [--mine] [--phase p]` | Deployment listing; `--mine` (owner-signed, needs the key) adds the owner-only fields. Empty result is `[]` + exit 0. |
| `settings <agent> [k=v …]` | Show the agent's configuration document; with `key=value` assignments, change it. Keys: `provider`, `model`, `thinking` (`low\|high\|max`), `others` (opaque JSON — quote it: `others='{"a": 1}'`, in the REPL too), and on a 0g-harness agent `sealed` / `harness` (a version's sha256 from the trust registry's lists, which `settings <agent> versions` prints — a bare show says on one line which versions run; refused for an agent of another framework). Assignments **merge** onto the stored document; an empty value (`thinking=`) clears a field. **Both** directions are owner-signed (needs the key). A write is a compare-and-swap against the version just read: a concurrent edit by another client is refused with `SETTINGS_CONFLICT` (exit 3), never overwritten. A merged document with no `model` is refused before signing — that is the one state the container hard-fails on. The chosen model is checked against its provider's configured catalog before signing — an absence is a warning on stderr. Native providers without a catalog accept a manual model ID. A provider change requires a registered matching key and image support, then reports pending reset; execute `reset` with that provider's key. |

Environment variables (override the config files):

```bash
export AGENTIC_ATTESTOR_URL=https://agentdna.0g.ai    # required — one URL selects the environment
export AGENTIC_PRIVATE_KEY=0x…                        # optional — owner surfaces; env only, no flag by design
export AGENTIC_RPC_URL=https://…                      # optional — overrides the attestor-advertised RPC
```

Scripts and agents: pass `--json` — stdout carries exactly one `{ok, data | error}` envelope (`error` = `{code, message, remedy?, details?}`, bigints serialized as strings) and progress goes to stderr. Exit codes are semantic: **0** ok · **1** unknown · **2** usage · **3** fixable precondition (run `error.remedy`, then retry) · **4** timeout · **5** auth.
