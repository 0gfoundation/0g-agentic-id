# AgenticID Contracts

The Solidity contract layer implements the **AgenticID protocol**. It custody-binds
to the canonical ERC-8004 identity registry and layers on the ERC-7857 intelligent
NFT to give AI agents running inside TEEs a verifiable on-chain identity, atomic
delivery of the data key, and a sybil-resistant reputation system.

---

## 1. Toolchain and build

### Environment

- **Foundry** (forge / cast / anvil) for contract compile, test, and scripts
- **solc 0.8.38**, pinned in `foundry.toml`; use the checked-in build settings
- **OpenZeppelin v5.0.2** — both `contracts` and `contracts-upgradeable`, vendored as submodules under `lib/`

### Install Foundry

**Normal environments**:
```bash
curl -L https://foundry.paradigm.xyz | bash
foundryup
```

**Older glibc environments** (Alibaba Cloud Linux 3, CentOS 8, etc., glibc < 2.33):
```bash
foundryup -i nightly --platform alpine    # musl static link, no system glibc dependency
```

### Install dependencies

All dependencies are in `.gitmodules`:

```bash
git clone --recurse-submodules <repo>
# or already cloned:
git submodule update --init --recursive
```

Version pinning (for reference only; a fresh clone will get these automatically):

| Dependency | Version |
|---|---|
| `openzeppelin-contracts` | v5.0.2 |
| `openzeppelin-contracts-upgradeable` | v5.0.2 |
| `forge-std` | **v1.12.0** (see warning below) |

> **forge-std remains pinned to v1.12.0.** Its original Solidity 0.8.24 codegen
> workaround is historical; the compiler upgrade does not also upgrade the test
> dependency. Details in [`../QUIRKS.md`](../QUIRKS.md).

### Compile and test

```bash
forge build                     # incremental compile to out/
forge build --force             # force full rebuild
forge test                      # full suite; 2 fork cases skip without FORK_RPC
forge test -vvvv                # verbose trace
forge test --match-path test/TransferFlow.t.sol   # one suite only
forge fmt                       # format
forge clean                     # clean out/
```

### Key `foundry.toml` settings

```toml
[profile.default]
src = "src"                     # source dir (foundry default)
libs = ["lib"]                  # OZ submodules
solc = "0.8.38"                 # locked
via_ir = true                   # ⚠️ required: giveFeedback's argument count causes stack too deep
optimizer = true
optimizer_runs = 1
evm_version = "cancun"
bytecode_hash = "none"          # omit the metadata hash; retain compiler-version CBOR

remappings = [
    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
    "@openzeppelin/contracts-upgradeable/=lib/openzeppelin-contracts-upgradeable/contracts/",
]
```

`via_ir = true` is required because `giveFeedback`'s argument count causes
stack too deep without it (details in [`../QUIRKS.md`](../QUIRKS.md)).
CBOR remains enabled; `bytecode_hash = "none"` is not `--no-metadata`.
With these settings the measured runtimes are AgenticID **23,811 bytes**,
TrustRegistry **5,905**, VerifiedFeedbackRegistry **12,902** and FeedbackBatcher
**3,056**, all under the 24,576-byte EIP-170 gate; rerun
`forge build --sizes --skip test --skip script` and `forge test` after changes rather than relying on
the remaining margin. The size report excludes scripts and test-only upgrade mocks;
`Eip170Size.t.sol` separately checks every production deployable in the full suite.
The validation run passed 377 tests, with two fork cases skipped.

### The trust registry

The deployer's trust decisions live in `TrustRegistry`, not in AgenticID: which
attestors may act for the platform (and the Tapp app instances they are bound
to), and which code may run an agent — code lists by kind (`IMAGE`, `SEALED`,
`HARNESS`; any other `bytes32` kind works too), each in listing order with a
`latest`. AgenticID's trust reads (`isTrustedAttestor`, `isValidFrameworkHash` —
the image list — `trustedAttestorAppBinding`, `instanceBoundAttestorsRequired`)
forward there, and its `registerWithSeal` / `setAgentURI` gates use them.

Adding trust waits; removing it does not. The registry's owner is the
environment's TimelockController (from TrustRegistry 1.1.0's owner move): a
listing, an attestor trusted or bound, the instance-binding switch and the
guardian are scheduled Timelock operations (`script/TrustRegistryCalls.s.sol`),
run after `minDelay` — 1 day on mainnet, 0 on test / dev — and cancellable until
then. The guardian, the environment's governance key, removes trust at once:
`delist` and `removeTrustedAttestor`, alone or batched through `multicall`.
The lists reach running agents: delist the sealed version they run and they
move within one heartbeat to the owner's pick or the newest listed version,
which then gets the agent key — so what can be listed waits for the delay
([`DEPLOYMENT.md`](DEPLOYMENT.md) §1).

The registry address is fixed in AgenticID's implementation (a constructor
argument, read back by `trustRegistry()`), so a beacon upgrade switches every
trust read at once and pointing at another registry is a new implementation
behind the Timelock. `forge create` an implementation with
`--constructor-args <TrustRegistry proxy>`. AgenticID 1.4.0 links no library;
`AttestorAppBindingLib` is now internal code of the registry (the deployed 1.3.0
implementations still link the old public library — [`UPGRADING.md`](UPGRADING.md)).

---

## 2. Contract layout

```
contracts/src/
├── AgenticID.sol                               main contract (identity + 7857 token + seal)
├── TrustRegistry.sol                           the deployer's trust decisions: trusted attestors
│                                               and code lists by kind (image / sealed / harness)
├── AttestorAppBindingLib.sol                   app-instance binding checks (internal to TrustRegistry)
├── VerifiedFeedbackRegistry.sol                TEE-verification layer over the canonical ERC-8004
│                                               Reputation Registry (attestFeedback + ServeProof,
│                                               attestVersionedFeedback for versioned proofs)
├── FeedbackBatcher.sol                         EIP-7702 delegate: canonical feedback + attest in
│                                               one atomic self-call (stateless, no beacon)
├── AgenticIDReputationRegistry.sol             DEPRECATED private reputation fork — replaced by
│                                               VerifiedFeedbackRegistry; kept for live deployments
├── ERC7857Upgradeable.sol                      7857 core (iTransferFrom + proof check)
├── ERC8004CanonicalBoundUpgradeable.sol        ERC-8004 identity, custody-bound to the
│                                               canonical registry (read-through / write-forward)
├── extensions/
│   ├── ERC7857AuthorizeUpgradeable.sol         off-chain authorized-users list
│   ├── ERC7857CloneableUpgradeable.sol         iCloneFrom
│   └── ERC7857IDataStorageUpgradeable.sol      IntelligentData storage/update
├── verifiers/
│   ├── BaseDataVerifier.sol                    transfer proof base (includes the pauser role)
│   └── TEEDataVerifier.sol                     TEE-signed ownership proof implementation
├── utils/
│   └── NonceRegistryUpgradeable.sol            replay protection (used by the verifier and
│                                               the reputation registries)
├── proxy/
│   ├── BeaconProxy.sol                         OZ re-export (so the compiler pulls it into artifacts)
│   └── UpgradeableBeacon.sol                   OZ re-export
└── interfaces/
    ├── ICanonicalIdentityRegistry.sol          the fixed canonical ERC-8004 registry AgenticID binds to
    ├── ICanonicalReputationRegistry.sol        the fixed canonical ERC-8004 Reputation Registry the
    │                                           verified-feedback layer anchors to
    └── I*.sol                                  all other interface definitions
```

### Canonical binding

The ERC-8004 identity is **not** reimplemented here — it is a custody binding to
the fixed canonical ERC-8004 IdentityRegistry (on 0G: mainnet `0x8004A169…`,
testnet `0x8004A818…`; chosen by chainId in `Deploy.s.sol`). Registration mints
the canonical token **to the AgenticID contract** (custody) and a local ERC-721
token with the **same agentId** to the real owner. So one agent spans two
records: the canonical registry (identity source of truth that ecosystem 8004
tooling already reads; the canonical token never leaves custody) and the local
AgenticID token (the transferable owner + the 7857 / seal extensions). agentIds
come from the canonical registry's global, 0-based counter, shared across all
registrants.

`AgenticID` composes these paths via C3 linearization:

```
AgenticID
  ├── ERC8004CanonicalBoundUpgradeable           (agentURI / metadata / agentWallet, via canonical custody)
  ├── ERC7857IDataStorageUpgradeable             (IntelligentData[])
  ├── ERC7857AuthorizeUpgradeable                (authorizedUsers[])
  ├── ERC7857CloneableUpgradeable                (iCloneFrom)
  └── Ownable2StepUpgradeable                     (two-step owner)
```

ERC-721 arrives via both the 8004 and 7857 paths; C3 collapses it to a single
instance: one agent = one local tokenId = one canonical agentId.

---

## 3. The three off-chain TEE roles

Contract logic expresses only half the protocol. The other half relies on three off-chain TEEs working together:

| Role | Secret it holds | Responsibility |
|---|---|---|
| **Attestor TEE** | KMS-derived keys only (no resident master) | Obtains each `agentSeal_priv` from KMS, derived per seal from `chainId ‖ contract ‖ sealId`; at mint, generates `dataKey` and seals it to `agentSeal_pub`; later provisions `agentSeal_priv` to an RA'd Agent TEE |
| **Agent TEE** | per-agent `agentSeal_priv` + `dataKey` | Runs the agent business; decrypts model/config with `dataKey`; signs ServeProof; during transfer, verifies AccessProof and hands the ECIES-encrypted `dataKey` to the Oracle TEE |
| **Oracle TEE** | `teeOracleAddress_priv` (signs OwnershipProof) + `Oracle_ECIES_priv` (ECIES-decrypts to extract `dataKey`) | During transfer: ECIES-decrypts to get `dataKey` → re-seals with `buyer_pubkey` → signs OwnershipProof; immediately discards `dataKey` |

Key security properties:
- `dataKey` flows only between TEEs and **never appears on chain in plaintext nor in any EOA wallet**.
- Single-TEE failures have bounded blast radius. If the Agent TEE goes down, the attestor re-provisions; if the Oracle TEE goes down, transfers pause but a restart recovers (no persistent state).
- A KMS outage is a protocol-level event, mitigated by cluster fault-tolerance: 0g-kms is a multi-node threshold cluster (the master exists only as shares), and k of n healthy is enough.

---

## 4. Flow 1: registration

### Path A: attestor-mint

**Off-chain steps** (inside Attestor TEE):
1. Generate `sealId` (random or per-policy); KMS derives `agentSeal_priv` from `chainId ‖ contract ‖ sealId`, giving `agentSeal_addr`
2. For each IntelligentData_i to be put on chain:
   - Generate `dataKey_i`
   - Encrypt the plaintext with `dataKey_i`, upload the ciphertext to off-chain storage
   - Compute `dataHash_i`
   - `sealedKey_i = E(dataKey_i, agentSeal_pub)`
3. Discard `dataKey_i` (attestor does not persist it)

**On-chain call**:
```solidity
AgenticID.registerWithSeal(
    to,                              // final owner, typically a user EOA
    agentURI,                        // may pass "" so owner sets it later via setAgentURI
    metadata[],                      // arbitrary key-value
    intelligentDatas[],              // list of (description, dataHash)
    sealedKeys[],                    // ordered to match intelligentDatas
    agentSeal_addr,
    sealId
)
```

Preconditions: `msg.sender` is a trusted attestor on the TrustRegistry
(`isTrustedAttestor`, maintained by the registry owner), and the sealed runtime's
`image_hash` is on the registry's image list (`isValidFrameworkHash`, checked
off-chain by the attestor before it provisions the seal). The call mints the
canonical token to the AgenticID contract (custody) and the local token to `to`.

**Events** — split across the two contracts:
- on the **canonical registry**: `Registered(agentId, agentURI, owner=AgenticID)`,
  `MetadataSet × N`, `URIUpdated` (identity record; `owner` is the custody contract)
- on **AgenticID**: `Transfer(0x0, to, agentId)` (local mint),
  `Updated(agentId, [], newDatas)`, `AgentSealSet(agentId, agentSeal_addr, sealId)`,
  `ITransferred(0x0, to, agentId, entries[])` (publishes the sealedKey payload)

**Agent TEE boots later**:
- It produces an RA quote and hands it to the attestor.
- The attestor verifies the RA, then delivers `agentSeal_priv`.
- The Agent TEE reads `ITransferred` on chain to obtain `sealedKey_i`, decrypts it to recover `dataKey_i`, loads the data, and comes online.

### Path B: self-mint

No TEE is involved; the user uploads the data themselves:
```solidity
AgenticID.register(agentURI, metadata[], intelligentDatas[], sealedKeys[])
```

`msg.sender == to`. The user decides which pubkey each `sealedKeys[i]` is sealed to (their own EOA key, some TEE, or any other choice). The contract **does not validate** the encryption target. If the caller loses the matching decryption key, future transfers cannot produce an OwnershipProof and the agent gets stuck.

In this case the agent has no `agentSeal`, cannot sign ServeProof, and cannot accumulate verified reputation. This is permanent: a seal is bound only at mint via `registerWithSeal` (Path A). There is no retroactive "seal an existing agent" call — `sealId` asserts the data has been TEE-confined since creation, which cannot be granted after the fact to a self-minted agent whose data was uploaded in the clear. A seal-bound agent requires the attestor-mint path.

### Key invariants

| Field | How it's set | After transfer |
|---|---|---|
| `agentSeal` | Bound once at mint (`registerWithSeal`); immutable | Retained |
| `sealId` | Immutable | Retained |
| `agentWallet` | Forwarded to the canonical registry's official 4-arg `setAgentWallet` (EIP-712 consent from `newWallet`, owner = AgenticID contract, deadline ≤ 5 min) | **Cleared** |
| `authorizedUsers` | Owner can add/remove | **Cleared** |
| `agentURI` / `metadata` | Owner (or trusted attestor for URI) writes via forward to canonical | Retained |
| `IntelligentData[]` | **Seal bound** → `agentSeal`, and from 1.5.0 a trusted attestor (which so pays the gas of the agent's commits), may call `update` / `updateAt`; **seal unbound** → owner-only | Retained |

---

## 5. Flow 2: reputation accumulation

Feedback itself lives in the **official canonical ERC-8004 Reputation Registry**
(on 0G: mainnet `0x8004BAa1…`, testnet `0x8004B663…`; bound to the same canonical
Identity Registry AgenticID custody-binds, so the agentId space is shared).
Clients submit feedback there directly — per-client attribution is native and
every 8004 reader sees it without adaptation. The local
`VerifiedFeedbackRegistry` stores only the **TEE-verification marks**: which
canonical entries were backed by a real service interaction, proven by a
ServeProof. Storage is canonical, trust is local.

### ServeProof (off-chain, signed by Agent TEE)

A client makes a real business call to the Agent TEE. After completing it,
the Agent TEE constructs the following inside the TEE:

```solidity
struct ServeProof {
    uint256   agentId;
    address   submitter;             // the only address permitted to redeem this proof
    uint256   timestamp;
    uint256   deadline;              // revert past expiry
    bytes32   taskHash;              // task hash (input/output/contract), chosen by the client; the verifier only ecrecovers, doesn't enforce semantics
    bytes32[] dataHashes;            // IntelligentData hash list loaded in the TEE at the time
    bytes32   frameworkHash;         // AgenticID framework code hash
    bytes     signature;             // signed by agentSeal_priv
}
```

Signed payload (domain-, submitter- and registry-bound: non-portable across
chains and protocol deployments, non-transferable across wallets, redeemable at
exactly one registry):
```
inner     = keccak256(abi.encode(block.chainid, identityRegistry, submitter,
                                 agentId, timestamp, deadline, taskHash,
                                 keccak256(abi.encodePacked(dataHashes)),
                                 frameworkHash))
digest    = keccak256(0x19 ‖ 0x00 ‖ verifiedFeedbackRegistry ‖ inner)   // EIP-191 version 0x00
signature = sign(digest, agentSeal_priv)                               // raw — no further EIP-191 wrap
```

`verifiedFeedbackRegistry` is the `VerifiedFeedbackRegistry` **proxy** address,
the EIP-191 "intended validator" (on chain:
`MessageHashUtils.toDataWithIntendedValidatorHash(address(this), abi.encodePacked(inner))`).
The sealed runtime learns it from `VERIFIED_FEEDBACK_ADDR`, which the attestor
injects at sandbox create from `ATTESTOR_VERIFIED_FEEDBACK_ADDR`. If the
container's `VERIFIED_FEEDBACK_ADDR` is unset, malformed or the zero address —
or its `getIdentityRegistry()` is not the container's `AGENTIC_ID_ADDR` — it
emits no `X-Agent-Proof` at all. On the attestor side, a blank or zero
`ATTESTOR_VERIFIED_FEEDBACK_ADDR` gives containers an empty value (so they emit
no proof), and a non-address value, or one whose `getIdentityRegistry()` is not
`ATTESTOR_AGENTIC_ID_ADDR`, fails attestor startup. Since
`VerifiedFeedbackRegistry` 1.2.0 this replaces the legacy `personal_sign(inner)` wrap, which is now
**rejected** — a hard cut with no fallback (rollout: [`DEPLOYMENT.md`](DEPLOYMENT.md) §7).
The digest is consensus-critical: five copies implement it independently —
the contract, `sealed/internal/proxy/`, the SDK's `ServeProof.ts`, the attestor
console's say-hi check and `attestor/scripts/verify-agent.sh` (the list is kept
in the root [`AGENTS.md`](../AGENTS.md)) — and all pin one known-answer vector
(`VerifiedFeedback.t.sol` `test_serveProofDigest_knownAnswerVector`).

### Versioned ServeProofs (v2)

The proof above is v1 and carries no version. From v2 on a proof names its
version — `VersionedServeProof` adds `version` and, for v2, what ran when it was
signed: `sealedHash` and `harnessHash` (each on the TrustRegistry's lists) and
the `inferenceURL` / `model` sealed's inference proxy forwarded with (the
0g-harness layered runtime, [`../sealed/LAYERS.md`](../sealed/LAYERS.md) §7).
The v2 inner hash opens with a version tag, so a v1 and a v2 signature never
verify as each other; the wrap is v1's:

```
innerV2 = keccak256(abi.encode(keccak256("AgentDNA.ServeProof.v2"),
                               block.chainid, identityRegistry, submitter,
                               agentId, timestamp, deadline, taskHash,
                               keccak256(abi.encodePacked(dataHashes)), frameworkHash,
                               sealedHash, harnessHash,
                               keccak256(bytes(inferenceURL)), keccak256(bytes(model))))
digest  = keccak256(0x19 ‖ 0x00 ‖ verifiedFeedbackRegistry ‖ innerV2)
```

`attestVersionedFeedback(agentId, feedbackIndex, proof, task)` takes it
(VerifiedFeedbackRegistry ≥ 1.3.0): any version but 2 reverts
`VerifiedFeedbackUnsupportedVersion`, then the v1 checks run in the v1 order, an
empty `task.method` skips the receipt opening, and the mark emits
`FeedbackVerified` followed by `VersionedFeedbackVerified` (the v2 fields).
`getServeLayers` reads the sealed and harness hashes back (zero for a v1 mark).
Known-answer vector: `VersionedFeedback.t.sol`
`test_serveProofDigestV2_knownAnswerVector` (the one sealed pins). The v1 entry
points are unchanged.

### On-chain submission — two calls by the client (SDK bundles them)

On EIP-7702-enabled chains (0G Galileo is — verified live) the SDK executes
both calls in ONE atomic type-4 transaction: the client EOA delegates to
`FeedbackBatcher` and self-calls `giveFeedbackAndAttest`, which runs in the
EOA's account context (msg.sender = the client for both inner calls) and reads
the assigned index inside the same transaction. A failed attest rolls back the
canonical write; `giveFeedbackAndAttestVersioned` is the same for a versioned
proof. Without 7702 the SDK falls back to the sequential two-tx flow below.

The delegation **persists** on the EOA (`getCode(you)` reads `0xef0100‖batcher`
while delegated); undelegate by signing a delegation to the zero address. When
an environment advertises a NEW batcher address, already-delegated EOAs keep
executing the old code until their next giveFeedback re-delegates (the SDK
does this automatically).

```solidity
// 1. feedback → the canonical registry (attribution = msg.sender, natively)
canonicalReputation.giveFeedback(agentId, value, valueDecimals,
                                 tag1, tag2, endpoint, feedbackURI, feedbackHash);

// 2. verification mark → the local registry
VerifiedFeedbackRegistry.attestFeedback(agentId, feedbackIndex, serveProof);
```

What `attestFeedback` verifies:
1. `agentId == proof.agentId`, and `proof.submitter == msg.sender` (only the declared client may redeem — closes front-running/theft); `0 < proof.timestamp ≤ proof.deadline` (1.2.0, FIND-15 — `dataHashes` / `frameworkHash` are stored as the seal-signed proof claims them, not checked against iData or the framework allowlist).
2. Reconstructs `inner`, wraps it as `toDataWithIntendedValidatorHash(address(this), inner)` (EIP-191 version 0x00, this registry's proxy as validator), ecrecovers that digest, and compares against `IAgenticID.getAgentSeal(agentId)`. A legacy `personal_sign`-wrapped proof reverts `VerifiedFeedbackInvalidProofSignature`.
3. The caller is not the agent owner, an approved operator, the agent's payment wallet (`getAgentWallet`, 1.2.0 — FIND-13), or the agent's own `agentSeal` (owner/operator checked against the **local** AgenticID owner — the canonical registry can't enforce this itself, it sees the AgenticID contract as every custody-bound token's owner). ERC-8004 conformance, not sybil resistance — see the residual below.
4. The canonical entry `(agentId, msg.sender, feedbackIndex)` exists, carries no mark yet, and its value is in range: |value| ≤ 1e9 with at most 18 decimals (1.2.0, FIND-04 — the canonical registry accepts up to 1e38, and one such entry used to make every summary over its client revert; else `VerifiedFeedbackValueOutOfRange`).
5. Registers `key = keccak256("SERVEPROOF", agentId, signature)` in NonceRegistry and validates `deadline` (each proof redeemable once).
6. Stores the proof's `dataHashes` / `frameworkHash` and emits `FeedbackVerified`.

**The sybil-resistance core** rests on two preconditions: only the Agent TEE
holds `agentSeal_priv`, **and** nothing in the TEE signs the ServeProof digest
on request. The second is not implied by the first — the sealed **sign socket**
(`/sign/personal_sign`, `/sign/typed_data`, `/sign/transaction`) lets the agent
process sign with agentSeal. Its preimages are only `0x19 0x45…`
(personal_sign), `0x19 0x01…` (EIP-712) or a transaction encoding the socket
builds from fields — never a raw hash, never EIP-191 version `0x00`. Because the
digest is `0x19 0x00 ‖ registry ‖ inner`, the agent cannot forge ServeProof
contents offline. (Before 1.2.0 the digest was `personal_sign(inner)`, which
the socket produced for any 32-byte message — audit FIND-01.) This socket
invariant is load-bearing: adding raw-hash or version-`0x00` signing to the
socket would reopen the forgery.

The canonical registry is permissionless — anyone can write unverified feedback
there — but a verification mark needs a genuine TEE-issued proof. Readers that
care about authenticity intersect canonical entries with the marks. That holds
from an environment's 1.2.0 upgrade block on (recorded in
[`DEPLOYMENT.md`](DEPLOYMENT.md) §6): marks from before it carry no FIND-01 /
FIND-02 guarantee, and the on-chain views (`isVerified`, `getServeData`,
`getVerifiedSummary*`) cannot exclude them — filter `FeedbackVerified` logs by
block instead.

**Residual (not closed by the above):** the agent — or its owner — can still
obtain *genuine* proofs by sending requests to its own proxy (e.g. loopback
`:8080`, or the public `/hello`) with an `X-Client-Address` it controls, then
redeem them from that wallet. The owner / operator / payment-wallet / agentSeal
self-feedback guard does not stop this — a fresh wallet (even one the seal funds) passes it.
This is the documented sybil class, which is why `getVerifiedSummary` takes an
explicit list of trusted clients.

### Other operations

- `revokeFeedback` / `appendResponse`: on the canonical registry directly (the client revokes their own entry; the mark stays but `getVerifiedSummary` follows the canonical revoked flag).

### Read interfaces

- `isVerified(agentId, client, idx)` — does this canonical entry carry a mark?
- `getVerifiedIndexes(agentId, client)` / `getVerifiedClients(agentId)` — enumerate the verified set.
- `getVerifiedSummary(agentId, clients[], tag1, tag2)` — aggregate the given clients' **verified** canonical entries (values read live from the canonical registry; revoked skipped, and so are pre-1.2.0 marks outside the value bound; sum + count, normalized to fixed 18 decimals; `clients` must be non-empty — the caller picks whom to trust). Off-chain `eth_call` only.
- `attestFeedbackWithTask(…, TaskReveal)` — additionally opens the proof's taskHash commitment (method / uri / body **hashes** / status — bodies stay private): the contract recomputes the hash and records the URI as the entry's **TEE-verified endpoint**. `getVerifiedEndpoint` reads it back; `getVerifiedSummaryForEndpoint(agentId, clients[], uri)` aggregates per interface without trusting client-declared tags (`uri` must be non-empty — `VerifiedFeedbackEndpointRequired`, 1.2.0: unrevealed entries store "", so an empty filter matched exactly the unproven ones, FIND-09). The reveal is rejected (`VerifiedFeedbackInvalidTaskReveal`) unless the method is in the known HTTP set, the URI starts with `/`, and `statusCode` is in **100..999** (exactly three digits — the range Go's `net/http` emits). The packed preimage is otherwise ambiguous: a 1–2 digit status would let a reveal shift body-hash bytes into the URI and record an endpoint the call never hit (audit FIND-02, enforced since 1.2.0).
- `getServeData(agentId, client, idx)` — the `dataHashes` and `frameworkHash` in effect at the time of that feedback. **This is the buyer's due-diligence entrypoint**: compare against `intelligentDatasOf(agentId)` to see whether the agent's data changed since the reputation was earned.
- `getServeLayers(agentId, client, idx)` — the `sealedHash` and `harnessHash` a versioned proof recorded (zero for a v1 mark; a v2 proof may claim zero too, so the `VersionedFeedbackVerified` event, emitted only for versioned proofs, tells them apart); check them against the TrustRegistry's sealed and harness lists.
- Every view above counts marks from before the environment's 1.2.0 upgrade block (`DEPLOYMENT.md` §6) as well, and those carry no FIND-01 / FIND-02 guarantee (audit data and verified endpoint not assured). The views take no block filter; a reader that needs only post-cut marks filters `FeedbackVerified` logs by block.

> **Deprecated — paused:** the previous private fork
> (`AgenticIDReputationRegistry`, proof-gated `giveFeedback` with its own
> feedback store) is replaced by this split. It remains deployed, paused, on
> the existing test and dev environments (mainnet never had one) and its source
> stays in the repo, but fresh deploys ship `VerifiedFeedbackRegistry` only.
> It still verifies the **legacy** `personal_sign(inner)` digest — which the
> agent process can obtain for any `inner` from its sign socket — so feedback
> it accepts is forgeable. Its pauser paused both live instances in the
> `VerifiedFeedbackRegistry` 1.2.0 cut window (dev 2026-10-21, test 2026-10-23;
> `DEPLOYMENT.md` §6). Registry-bound 1.2.0 proofs
> do not verify on it, so one proof can no longer be redeemed on both.

---

## 6. Flow 3: transfer and clone

Transfer behaviour splits on whether the agent has a seal (`getAgentSeal(tokenId) != 0`):

- **Seal-bound agent** (operating entity): ownership moves with the standard
  ERC-721 `transferFrom` / `safeTransferFrom` — a plain owner change. iData stays
  TEE-locked under the immutable `agentSeal`, so nothing is re-encrypted; operation
  rights follow ownership off-chain (the attestor re-provisions the new owner).
  `iTransferFrom` and `iCloneFrom` **revert** for seal-bound tokens
  (`AgenticIDSealedAgentUseTransfer` / `AgenticIDCannotCloneSealedAgent`).
  Forking a seal-bound agent goes through the attestor's `/clone` endpoint in
  one of two authorization modes (issue #133): **owner mode** — the source's
  current owner signs an `AgenticID.Clone.v1` intent; **contract mode**
  (marketplace fork) — the BUYER signs an `AgenticID.CloneContract.v1` intent
  binding `keccak256(auth_data)` and the authorizer. Both mint through
  `CloneGate.cloneFrom`: the source's current owner needs no policy, anyone
  else is judged by the owner-configured `ICloneAuthorizer` (atomic policy
  consult; the gate is a SATELLITE contract — AgenticID itself sits near the
  EIP-170 bytecode ceiling and is unchanged).
- **Non-seal agent** (data blob): plain transfers stay disabled; ownership moves
  only through the proof-gated `iTransferFrom` below, which atomically re-encrypts
  the dataKey to the buyer. `iCloneFrom` works.

### Cloning seal-bound agents: the `CloneGate` satellite

Every clone of a seal-bound agent mints through `CloneGate.cloneFrom`.
Everything lives in `CloneGate` — AgenticID is untouched (it sits near the
EIP-170 ceiling; new capabilities ship as companion contracts, like
`VerifiedFeedbackRegistry`). The gate must be a trusted attestor on the
TrustRegistry (it mints through `registerWithSeal`); pausing AgenticID pauses
cloning.

- **Owner clone:** a `caller` who is the source's current owner (the attestor
  verified the owner-mode signature against live `ownerOf`) is allowed
  outright, to any `to`. The policy is not consulted; the data-hash, arity
  and fresh-seal checks still apply.
- **Policy clone (issue #133):** any other caller needs the source owner's
  policy. The marketplace-fork flow:

1. **Publisher opts in once:** `CloneGate.setCloneAuthorizer(tokenId, authorizer)`
   — an `ICloneAuthorizer` whose `canClone(source, to, caller, authData)`
   pure-view verdict decides contract-mode clones. The config binds the owner
   who set it: an ownership transfer auto-invalidates it (no transfer hook
   needed — `cloneAuthorizerOf` returns the EFFECTIVE authorizer, 0 when the
   owner changed). Invalidation means dormant, not erased: if the setting
   owner re-acquires the token (A→B→A) their old policy silently becomes
   effective again — clear with `setCloneAuthorizer(id, 0)` to erase for
   good. `cloneSourceOf` lineage survives transfers (historical fact). Zero
   authorizer → contract mode fails closed.

   Publishers who don't want to write a policy point their token at the
   OFFICIAL stock policy, **`StandardCloneAuthorizer`** (immutable, no
   roles): a pure per-buyer permission SWITCH keyed
   `(sourceAgentId, buyer)` — `grant`/`revoke` are gated on the source's
   CURRENT owner (the seller — no platform admin), `authData` is ignored,
   and each grant carries the same owner-at-set lazy invalidation as the
   gate config itself. It is deliberately not per-ticket: under the view
   `canClone` trust model N grants would equal 1 grant, so order
   bookkeeping stays in the seller's records and one-time consumption is
   the seller revoking after the `ClonedFrom` event — see
   `ICloneAuthorizer`'s trust-model natspec. `examples/DevCloneAuthorizer`
   remains the bare-bones skeleton for integrators writing their own.
2. **Buyer forks:** signs a clone-intent whose canonical binds the operation
   (idempotency key, source, target) **and its policy context**
   (`keccak256(auth_data)` + the authorizer address — so a relayer can
   transport the intent but cannot replay it under different auth data or
   across a policy rotation), then submits via the attestor `/clone` (or
   `ag.agent.clone({ authorization: { authData } })` in the SDK).
3. **Atomic gate:** the attestor worker mints through `CloneGate.cloneFrom`,
   which consults `canClone` and calls AgenticID's `registerWithSeal` in the
   same transaction — a late deny, an invalidated authorizer, or a stale
   re-seal reverts everything. `nonReentrant`, matching the
   iTransferFrom/iCloneFrom pattern. A reverting authorizer bubbles its own
   revert data (fail-closed, diagnostics preserved); `CloneGateDenied` is
   reserved for unconfigured/invalidated/declined.

**Lineage.** Every gate clone records `cloneSourceOf(clone) = source` and emits
`ClonedFrom(source, clone, to, caller)`. Before CloneGate 1.2.0 the attestor's
owner mode minted through `registerWithSeal` directly and left no lineage; a
trusted attestor records such a clone's source once with
`recordCloneSource(source, clone, to, caller)` (same event, with `to` = the
clone's owner when recorded and `caller` = 0 when the attestor did not record
the initiator; a recorded source is never overwritten). `cloneSourceOf` returns 0 for "no source", so agent 0 cannot
be a recorded source; the deployed AgenticIDs hold no agent 0.

### Upstream merge verdict: `mergeAllowed`

A clone can merge its source's later iData versions
([`docs/clone-merge.md`](../docs/clone-merge.md)). The clone's sealed runtime
asks `CloneGate.mergeAllowed(clone)` → `(source, allowed)` before it pulls a
newer source version. Allowed when the clone has a recorded source and either

- the clone's current owner is the source's current owner, or
- the source's effective policy says yes: `ICloneMergeAuthorizer.canMerge(source,
  clone, cloneOwner)` when the authorizer announces that interface through
  ERC-165, else `canClone(source, cloneOwner, cloneOwner, "")`.

A missing token, no effective policy, a policy revert or a malformed answer is
`false`; the view does not revert. The source changing hands clears its policy,
as for clones; a clone changing hands is judged afresh for its new owner.
`canMerge` receives the clone's id, so a policy can grant per clone instead of
per owner. `StandardCloneAuthorizer` 1.1.0 implements `ICloneMergeAuthorizer`
with the same per-wallet grant as `canClone`: a clone receives updates while
its current owner holds an effective grant. The deployed 1.0.0 (no ERC-165)
gives the same answer through the `canClone` fallback.

### `iTransferFrom` (non-seal): change ownership and atomically deliver dataKey

**Off-chain preparation** (run once per IntelligentData):

1. **Buyer signs AccessProof**
   ```
   inner = keccak256(abi.encode(chainId, erc7857, tokenId, from, isClone, dataHash, buyer_targetPubkey, nonce_ap, deadline_ap))
   ap.proof = personal_sign(inner, buyer_priv)
   ```
   `buyer_targetPubkey` has two modes: an empty string means use the buyer's Ethereum pubkey (64-byte uncompressed); a non-empty value is a caller-chosen encryption pubkey. `chainId` and `erc7857` (the AgenticID token contract address) domain-separate both proofs so a signature can't be replayed on another chain or contract; `tokenId` and `from` (the token being sold and its seller) bind them to this token, so a look-alike token that declares the same dataHash cannot redeem them, and `isClone` (`false` here, `true` for `iCloneFrom`) binds the action, so transfer proofs cannot be redeemed as a clone (1.2.0, audit FIND-05).

2. **Agent TEE and Oracle TEE collaborate**
   - The seller hands the buyer-signed AccessProof to the seller's Agent TEE.
   - The seller's Agent TEE verifies the AccessProof signature (the recovered signer must equal `to` or `accessDelegates[to]`), then decides whether to authorize this transfer.
   - The seller's Agent TEE looks up `Oracle_pubkey` via TappRegistry. A TappRegistry-registered Oracle has already been RA'd, so no repeat attestation is needed.
   - The Agent TEE decrypts `dataKey` and ECIES-encrypts it to `Oracle_pubkey`, producing `cipher`.
   - The Agent TEE sends `cipher + tokenId + from + buyer_targetPubkey + nonce_op + deadline_op` to the Oracle TEE.
   - The Oracle TEE ECIES-decrypts to recover `dataKey`, then re-seals it with `buyer_targetPubkey` to produce `sealedKey_new`.
   - The Oracle TEE signs OwnershipProof:
     ```
     inner = keccak256(abi.encode(chainId, erc7857, tokenId, from, isClone, dataHash,
                                  sealedKey_new, buyer_targetPubkey, nonce_op, deadline_op))
     op.proof = personal_sign(inner, teeOracleAddress_priv)
     ```
   - The Oracle immediately discards `dataKey`.

3. **The seller assembles a `TransferValidityProof[]` and submits it.**

**On-chain call**:
```solidity
AgenticID.iTransferFrom(from, to, tokenId, proofs[])
```

Contract logic (`ERC7857Upgradeable._proofCheck` and `BaseDataVerifier.verifyTransferValidity`):
1. `_checkAuthorized(from, msg.sender, tokenId)`: the caller must be owner or approved.
2. For each proof:
   - `ap.dataHash == op.dataHash`.
   - The AccessProof signature must recover to `accessAssistant`, which must equal `to` or `accessDelegates[to]`.
   - The OwnershipProof signature must recover to `teeOracleAddress`.
   - Both signatures are checked over the `tokenId` / `from` of this call and the action — `_proofCheck` passes them to `verifyTransferValidity(tokenId, from, isClone, proofs)`.
   - Both nonces go through NonceRegistry (under `msg.sender` plus a category-tag namespace; since 1.2.0 the access nonce also under its recovered signer, the ownership nonce under the tokenId), with their own deadline checks.
   - Encryption target check: in Ethereum mode, requires `keccak256(targetPubkey)[12:] == to`; in custom mode, requires `keccak256(targetPubkey) == keccak256(wantedKey)`.
3. After validation, walks the MRO `_update` chain: `agentWallet` and `authorizedUsers` are cleared, while `agentSeal` and `sealId` are retained.
4. Emits `ITransferred(from, to, tokenId, entries[])`, the authoritative transfer event.

**Two paths for the buyer after transfer**:
- **Read-only data**: decrypt `sealedKey_new` with the priv matching `buyer_targetPubkey` to recover `dataKey`, then download and decrypt IntelligentData for local use. No TEE or attestor is needed, but the buyer cannot sign ServeProof and reputation accrual stops.
- **Take over operating the agent**: deploy your own Agent TEE and go through attestor RA to receive the same `agentSeal_priv` (set-once guarantees the address doesn't change). Inside the TEE the buyer now holds both `dataKey` and `agentSeal_priv`, continues serving clients, and signs new ServeProofs.

### `iCloneFrom` (non-seal): mint a clone token, source untouched

`ERC7857CloneableUpgradeable.iCloneFrom(from, to, tokenId, proofs[])`

- Only for **non-seal** sources; reverts `AgenticIDCannotCloneSealedAgent` if the
  source has a seal (a clone would re-seal the shared dataKey to the clone target,
  leaking the source's data, and couldn't operate under its own seal — fork a
  seal-bound agent through the attestor instead).
- Proof validation **is identical to iTransferFrom** (same `_proofCheck`; the proofs are signed over the source `tokenId`, its owner `from` and `isClone = true`).
- The source `tokenId` is untouched; `_incrementTokenId` registers a fresh
  **canonical identity** (new global agentId, custodied) and mints `newTokenId` to `to`.
- The new token inherits the same `IntelligentData[]` and **has no seal**
  (`getAgentSeal(newTokenId) == 0`).
- Emits `Cloned(tokenId, newTokenId, from, to, entries)`. Does not emit `ITransferred`.

---

## 7. Replay protection: NonceRegistry

`contracts/src/utils/NonceRegistryUpgradeable.sol` is inherited by the **transfer
verifier** and the **reputation registries** (each keeps its own store). AgenticID
itself does not consume nonces — `setAgentWallet` is forwarded to the canonical
registry, which uses a ≤ 5-minute deadline (no nonce).

| Operation | consumed in | nonce key derivation |
|---|---|---|
| transfer access proof | verifier | `keccak256("ERC7857_TRANSFER_ACCESS", erc7857Contract, signer, nonce)` — `signer` (the recovered buyer / delegate) since 1.2.0, so two buyers picking the same nonce bytes don't collide (FIND-06) |
| transfer ownership proof | verifier | `keccak256("ERC7857_TRANSFER_OWNERSHIP", erc7857Contract, tokenId, nonce)` — `tokenId` since 1.2.0, so an oracle proof for another token can't burn this one's nonce |
| ServeProof | verified-feedback registry (and the deprecated fork) | `keccak256("SERVEPROOF", agentId, signature)` |

Each nonce consumption also checks `block.timestamp <= deadline` and rejects a
deadline beyond `now + maxProofAge` (`NonceDeadlineTooFar`). Records can be
reclaimed via `cleanExpiredNonces(keys)` once `now > consumedAt + maxProofAge` —
by then the proof has expired. That only holds while `maxProofAge` never
shrinks, so since 1.2.0 `setMaxProofAge` is raise-only and bounded to
2 hours–365 days (twice the ServeProof window), and `initialize` checks the same range (audit FIND-07:
lowering it reopened still-valid consumed proofs to replay).

---

## 8. Key design points

- **Canonical custody binding.** The identity record lives on the fixed canonical
  ERC-8004 registry; AgenticID custodies its token (one global agentId, the canonical
  record never leaves custody) and exposes the same identity through read-through /
  write-forward. Ecosystem 8004 tooling reads the canonical registry and sees AgenticID
  agents natively; the transferable owner lives on the local AgenticID token.
  - **Resolving the real owner (for integrators).** Because AgenticID custodies the
    canonical token, `canonical.ownerOf(agentId)` returns the **AgenticID contract**
    for every 0G agent, not the human owner — by design. To get the real owner, read
    **`AgenticID.ownerOf(agentId)`** (the local token). External ERC-8004 consumers,
    and any registry that enforces owner-based rules (e.g. anti-self-rating via
    `ownerOf`), must resolve a 0G agent's owner through the AgenticID contract, not the
    canonical singleton. The canonical singleton is shared and cannot be changed to
    report otherwise.
- **Governance: direct two-step owner, Timelocked upgrades.** AgenticID,
  TrustRegistry, TEEDataVerifier and VerifiedFeedbackRegistry are `Ownable2Step` (1.2.0, audit
  FIND-16): `transferOwnership(x)` only sets `pendingOwner` (event
  `OwnershipTransferStarted`), and ownership moves when `x` calls
  `acceptOwnership()`. Owner-only admin — `setVerifier` /
  `setTeeOracleAddress`, `setPauser`, `setMaxProofAge` (raise-only) — is a
  direct call, not timelocked; beacon upgrades go through the Timelock (1-day
  `minDelay` on mainnet, 0 on testnet / dev), and so does every addition of
  trust on the TrustRegistry, whose owner is the Timelock and whose guardian
  removes trust at once (§1, "The trust registry").
  The swap setters refuse `address(0)` (`AgenticIDZeroAddress` /
  `TEEDataVerifierZeroAddress`) and emit `VerifierUpdated` / `TeeOracleUpdated`
  (old, new), like `PauserUpdated` (FIND-12). Who holds each role per
  environment: [`DEPLOYMENT.md`](DEPLOYMENT.md) §1 / §6.
- **agentSeal / sealId: set-once, permanently bound.** An agentId's seal is set once and is not cleared on transfer. When the hardware changes, the attestor provisions the same `agentSeal_priv` to the new Agent TEE.
- **Transfer splits on seal.** Seal-bound agents transfer ownership-only via standard `transferFrom` (data stays TEE-locked); non-seal agents transfer via proof-gated `iTransferFrom` (re-encrypts dataKey to the buyer). `iCloneFrom` is non-seal-only.
- **mint symmetry**: both `register` and `registerWithSeal` emit `ITransferred(0x0, to, agentId, entries[])`, so the indexer handles mint and transfer uniformly.
- **dataKey flows only between TEEs**: the attestor generates and discards it; the Agent TEE holds it; the Oracle TEE holds it briefly during transfer and discards it. Only the ciphertext (sealedKey) appears on chain.
- **Oracle encryption pubkey lives in TappRegistry**: it is published via 0g-Tapp's `TappRegistry` contract (an external dependency, already deployed) through its `getNode` / `getNodeList` views. It does not live in `TEEDataVerifier` storage, which keeps the verifier clean. The Agent TEE queries the registry directly during a transfer.
- **8004 compatibility is canonical on both axes.** Identity is bound by custody to the canonical ERC-8004 Identity Registry (the 0x8004… singleton), so 8004 identity tooling and scanners see AgenticID agents natively. Feedback is submitted by clients **directly to the canonical Reputation Registry** (native per-client attribution, readable by every 8004 tool), and the local `VerifiedFeedbackRegistry` adds the TEE layer: a mark per canonical entry that was backed by a ServeProof, plus the proof's audit data. Readers that care about authenticity intersect the two; readers that don't still get standard 8004 reputation. The parameterless identity `register()` overloads remain **deliberately disabled** (registration must carry IntelligentData). The previous private reputation fork (`AgenticIDReputationRegistry`) is **deprecated** — live on existing environments, absent from fresh deploys; it still accepts the legacy ServeProof digest and must be paused (§5). Targeted ERC-8004 revision: **2026-01-25**.

---

## 9. Tests

379 Foundry tests across 35 suites (377 pass, 2 fork tests skip unless
`FORK_RPC` is set), all green under `forge test`. Coverage spans every
`external` / `public` function and every documented error path.

| Suite | Cases | Coverage |
|---|---|---|
| `AgenticID.t.sol` | 10 | register / registerWithSeal / disabled overloads / attestor allowlist |
| `AgentSeal.t.sol` | 6 | bound at mint / sealId collision / seal-address reuse (FIND-08) / zero values / non-attestor |
| `TransferFlow.t.sol` | 30 | iTransferFrom eth + custom modes, delegate, signatures / nonce / deadline / pubkey full attack surface; token and action binding — a look-alike can't redeem copied proofs, either proof alone is bound, `from` is bound, clone proofs don't transfer (FIND-05); per-signer access nonces (FIND-06) and per-token ownership nonces; access + ownership digest known-answer vectors |
| `Clone.t.sol` | 11 | iCloneFrom + source preserved + new token has no seal + Cloned vs ITransferred + a look-alike can't redeem the source's proofs + transfer proofs don't clone |
| `TransferHook.t.sol` | 4 | `_update` clears agentWallet / authorizedUsers, retains seal / data / URI / metadata |
| `VerifiedFeedback.t.sol` | 47 | attestFeedback ServeProof verification / canonical-entry binding / self-feedback (owner, operator, payment wallet, agentSeal) / value bound ±1e9, ≤ 18 decimals (FIND-04) / proof timestamp (FIND-15) / raise-only maxProofAge incl. the cleanup-replay scenario (FIND-07) / verified summary against the canonical registry mock / task-receipt opening incl. the statusCode 100..999 bound, the status-0 shifted-split forgery and the empty-endpoint filter (FIND-09) / registry-bound digest: legacy personal_sign, EIP-712-wrapped and other-validator proofs rejected (and a registry-bound proof rejected by the deprecated fork), plus the cross-impl digest known-answer vector (inner + signed + legacy) and the sealed proxy's pinned taskHash vector redeemed via attestFeedbackWithTask |
| `VersionedFeedback.t.sol` | 13 | attestVersionedFeedback (ServeProof v2): the v2 digest known-answer vector sealed pins (and v1's from the same fields), and the same with a non-ASCII model (hashed as UTF-8) / sealed and harness hashes recorded, both events / task reveal and the endpoint summary / only version 2 accepted / v1 and v2 signatures never pass as each other / every layer field signed / the v1 checks (agent, submitter, replay, already verified, self-feedback, pause) / getServeLayers zero for a v1 mark |
| `FeedbackBatcher.t.sol` | 11 | EIP-7702 delegated batch (7702 cheatcodes): atomic write+attest for v1 and versioned proofs, bad-proof rollback, self-call guard vs direct/outsider calls, delegated EOA still receives ETH / safe-minted NFTs |
| `Reputation.t.sol` | 24 | deprecated fork: giveFeedback ServeProof verification (legacy personal_sign digest) + revoke / appendResponse, all paths (incl. the inner-hash known-answer vector) |
| `DataStorage.t.sol` | 16 | update / updateAt + empty / out-of-range / non-owner / by a trusted attestor, one no longer trusted, one on an agent without a seal |
| `Authorize.t.sol` | 9 | add/remove/query/clear authorization + duplicate / zero address / non-owner |
| `AgentWallet.t.sol` | 8 | setAgentWallet EIP-712 + expired / replay / non-owner / unset |
| `AgentURIAndMetadata.t.sol` | 9 | setAgentURI / setMetadata + overwrite / nonexistent |
| `VerifierAdmin.t.sol` | 11 | oracle rotation (zero rejected, `TeeOracleUpdated`) / pause (pauser role) / maxProofAge (raise-only, initialize range) / onlyOwner |
| `AgenticIDAdmin.t.sol` | 14 | the trust registry fixed by the implementation (zero rejected) / attestor add/remove and image hashes through it / setVerifier (zero rejected, `VerifierUpdated`) / onlyOwner / pause coverage — URI (owner and attestor), metadata, wallet and usage-grant writes blocked, revocations and wallet unset open (FIND-11) |
| `TrustRegistry.t.sol` | 21 | code lists: listing order and `latest` through middle / head / tail delists and re-lists, kinds kept apart, any kind works, zero / duplicate / unlisted rejected, events / owner-only adds / atomic `multicall` / initializers / two-step ownership / state across a beacon upgrade; the guardian (1.1.0): set by the owner only, removes trust alone or in a `multicall` and adds none, cleared by zero; 1.0.0 → 1.1.0 from the frozen 1.0.0 source (`test/mocks/TrustRegistryV1_0_0.sol`, its interface in `test/mocks/v1_0_0/`) keeps lists, attestors, bindings and owner with the guardian zero; the owner move to a 1-day Timelock, a listing through schedule / execute (not before the delay, cancellable) and the guardian's immediate delist; `HandOverTrustRegistry.s.sol`'s calls and refusals, `TrustRegistryCalls.s.sol`'s call check |
| `AttestorAppBinding.t.sol` | 11 | attestor app-instance binding on the TrustRegistry: owner-only, recycled app / changed owner / failing or malformed registry deny, one-way instance mode, input checks; AgenticID's mint and URI gates and forwarded reads follow the registry, and its retired trust slots are never written |
| `TwoStepOwnership.t.sol` | 6 | AgenticID / TEEDataVerifier / VerifiedFeedbackRegistry: propose leaves the owner in place, only the pending owner accepts, rights move on accept; re-proposal replaces, `address(0)` cancels |
| `Upgradeable.t.sol` | 9 | Timelock-upgraded beacon (non-Timelock rejected / before-delay rejected / after-delay succeeds + state retained) + pauser role (non-pauser rejected / pause blocks write paths / view still works / unpause / setPauser rotation) |
| `CanonicalBinding.t.sol` | 10 | canonical custody (token held by contract, survives local transfer) / global agentId counter / URI + metadata canonical visibility / agentWallet cleared at mint / agentId-0 sealId sentinel / clone registers a new canonical id / metadata + wallet views revert for a third-party canonical agent (FIND-14) |
| `UpgradeReputation.t.sol` | 2 | reputation beacon owned by Timelock + feedback storage survives beacon upgrade |
| `UpgradeVerifiedFeedback.t.sol` | 5 | VerifiedFeedbackRegistry 1.1.0 → 1.3.0 through the Timelock (pre-upgrade impl = frozen 1.1.0 source in `test/mocks/`): marks / audit data / endpoints / config / nonces survive, and old marks read zero sealed / harness hashes; legacy-format proofs rejected after the cut, registry-bound accepted; owner preserved and two-step afterwards; a pre-upgrade out-of-range mark is skipped by summaries instead of making them revert |
| `UpgradeVerifiedFeedbackFrom1_2_0.t.sol` | 3 | VerifiedFeedbackRegistry 1.2.0 → 1.3.0, the upgrade path of test and mainnet (pre-upgrade impl = frozen 1.2.0 source, `test/mocks/VerifiedFeedbackRegistryV1_2_0.sol`): every stored word of the namespace's fixed fields, the owner slots and each mark's record is unchanged and the appended layer hashes read zero; a v1 proof signed before the upgrade still verifies after it, and v2 proofs verify from then on |
| `UpgradeGovernance.t.sol` | 7 | AgenticID 1.1.0 → 1.4.0 and TEEDataVerifier 1.1.0 → 1.2.0 from frozen 1.1.0 sources (and their frozen bases in `test/mocks/v1_1_0/`) through a 1-day Timelock (mainnet's delay, owner-proposer, open execution), the allowlists copied into a TrustRegistry first: seal bindings / iData / URI / metadata / allowlists / verifier / oracle / nonces survive; two-step ownership, zero-address guards and seal-address uniqueness live after the upgrade; 1.1.0-format transfer proofs rejected, token-bound ones accepted; either impl upgraded alone breaks non-seal transfers; a pre-upgrade seal is refused by CloneGate as its own source's clone seal |
| `UpgradeAgenticID.t.sol` | 12 | AgenticID 1.3.0 → 1.4.0 from the frozen 1.3.0 source (`test/mocks/AgenticIDV1_3_0.sol`, its linked library and interface in `test/mocks/v1_3_0/`) in test / dev / mainnet's shape: `script/TrustMigration.sol` fed 1.3.0's events copies only what is trusted now (bound attestor and CloneGate, the instance mode, listed image hashes in order; not a removed, an inert or a stale-bound attestor); its check catches a gap, an image hash beyond the kept set and — with the registry's own logs among the candidates — an attestor trusted only there; `IMAGES` keeps only the named hashes and refuses one AgenticID does not list; `ScheduleUpgrade.s.sol` refuses an implementation reading another registry, a registry without code or under another owner; the upgrade switches every trust read at once, keeps agents and seals, and new trust changes land in the registry only; after it the check proves the kept hashes; an empty registry trusts nothing; rolling back to 1.3.0 restores its own lists |
| `CloneGate.t.sol` | 25 | cloning satellite: setCloneAuthorizer gating / cloneFrom happy path + every revert (attestor, no/denying/reverting authorizer, arity, sealId, reused source seal, paused) / the source's current owner clones without a policy (a former owner does not; data and seal checks still apply) / owner-at-set invalidation on transfer / lineage |
| `CloneGateMerge.t.sol` | 12 | `mergeAllowed`: no source, same owner without a policy, other owner by policy, clone or source changing hands, `canMerge` preferred when announced (with its arguments), policy revert / malformed / code-less answer denies; `recordCloneSource`: backfill + event, trusted attestor only, never overwrites, rejects source 0 / self / missing tokens |
| `StandardCloneAuthorizer.t.sol` | 13 | stock per-buyer clone policy: seller-only grant/revoke, per-agent scoping, grant dies on transfer and revives on re-acquire, clone through the gate; `canMerge` follows the clone owner's grant, ERC-165, merge verdict through the gate when the clone changes hands |
| `UpgradeCloneGate.t.sol` | 1 | CloneGate 1.1.0 → 1.2.0 through a Timelock (pre-upgrade impl = the frozen 1.1.0 source in `test/mocks/`): policy and lineage kept; merge verdict through a frozen StandardCloneAuthorizer 1.0.0 (`canClone` fallback); backfill and owner clone on the upgraded gate |
| `Eip170Size.t.sol` | 1 | every deployed impl fits the EIP-170 runtime-size limit |
| `InitializerGuard.t.sol` | 3 | Neither proxy nor impl can re-init |
| `StorageLayout.t.sol` | 3 | every ERC-7201 slot constant (TrustRegistry's included) matches its namespace derivation (+ the intentional BaseDataVerifier literal); OZ's `Ownable2Step` slot pinned and disjoint from all of ours |
| `DeployScript.t.sol` | 8 | deploy-script governance (`script/MainnetGovernance.sol`), library-level and end to end. `Deploy.s.sol`: on chain 16661 Timelock `minDelay` defaults to / requires ≥ 86400, no external Timelock admin, and unusable or ambiguous PROPOSERS / EXECUTORS (empty, a `0x0` proposer, OWNER not a proposer, `0x0` mixed into named executors, named executors without OWNER) revert before broadcast; elsewhere delay 0, OWNER admin, role sets unchecked. `DeployVerifiedFeedback.s.sol` / `DeployCloneGate.s.sol`: on chain 16661 refuse a weak or code-less `TIMELOCK`, accept a ≥ 1-day one; any elsewhere |
| `ERC165.t.sol` | 2 | 9 declared interfaces accepted, `0xffffffff` / unknown rejected |
| `CanonicalForkIntegration.t.sol` | 2 | self-mint + verified-feedback attest against the live canonical registries (runs only with `FORK_RPC` set; skips otherwise) |

Shared scaffolding lives in `test/AgenticIDTestBase.sol`: three EIP-191 variants
(hex-encoded for transfer proofs; raw 32-byte `personal_sign` for the deprecated
fork's ServeProof and as the rejected legacy format; version `0x00`
intended-validator for `VerifiedFeedbackRegistry` ServeProofs), proxy deployment, and helpers for proofs and mints. A new suite usually just
inherits this base and adds the business assertions.


## 10. Further reading

- **[`DEPLOYMENT.md`](DEPLOYMENT.md)** — full deploy / upgrade / Etherscan-verify
  runbook (18 contracts in a single deploy, Timelock two-stage upgrade, how
  `verify.sh` works, 0g Galileo testnet and 0G mainnet reference addresses +
  per-environment governance).
